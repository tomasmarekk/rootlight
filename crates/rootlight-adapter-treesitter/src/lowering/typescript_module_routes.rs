//! Retains physical module-route metadata for bounded TypeScript supplemental planning.
//! The project adapter still supplies binding and export authority from the full bytes.

use super::*;

mod explicit_names;
mod value_syntax;

pub use explicit_names::{
    TypeScriptExplicitNameRoutes, TypeScriptExplicitNameSelection, TypeScriptNamedReexport,
};
pub use value_syntax::{
    TypeScriptAccessorParameter, TypeScriptAssignedCallable, TypeScriptBooleanFactoryReturn,
    TypeScriptCapturedCallbackAssignment, TypeScriptComputedIteration,
    TypeScriptComputedRegistration, TypeScriptDefaultValue, TypeScriptForwardedArgument,
    TypeScriptGlobalInstallation, TypeScriptIndexedProperty, TypeScriptMemberCallableValue,
    TypeScriptNestedMemberWrite, TypeScriptOptionMember, TypeScriptQueuedCall,
    TypeScriptReturnedCallableMember, TypeScriptReturnedPropertyRegistration,
    TypeScriptSubclassOptionFactory, TypeScriptSuppliedCallbackValue, TypeScriptValueImport,
    TypeScriptValueSyntax, TypeScriptVitestSetup,
};

/// One exact native module specifier from an untruncated TypeScript parse.
#[derive(Debug, Clone, Copy)]
pub struct TypeScriptModuleRoute<'a> {
    /// The unescaped module text in the authenticated source.
    pub module: &'a str,
    /// The enclosing native static import. Export routes have no import span.
    pub import: Option<SourceSpan>,
    /// The enclosing explicit named re-export, when it writes binding names.
    pub named_export: Option<SourceSpan>,
    /// The enclosing written wildcard re-export statement.
    pub wildcard_export: Option<SourceSpan>,
    /// The original quoted module string.
    pub module_span: SourceSpan,
}

/// Complete module routes and the supported supplemental planning scopes.
#[derive(Debug)]
pub struct TypeScriptModuleRoutes<'a> {
    routes: Vec<TypeScriptModuleRoute<'a>>,
    import_closure: bool,
    source_hash: ContentHash,
    file: FileId,
}

impl<'a> TypeScriptModuleRoutes<'a> {
    /// Routes available to the existing import recovery planner.
    #[must_use]
    pub fn import_closure(&self) -> Option<&[TypeScriptModuleRoute<'a>]> {
        self.import_closure.then_some(self.routes.as_slice())
    }

    /// Routes available to the authored re-export recovery planner.
    #[must_use]
    pub fn authored_exports(&self) -> &[TypeScriptModuleRoute<'a>] {
        &self.routes
    }
}

impl TreeSitterStructuralArtifact {
    /// Reads native static module routes from a retained, clean parser artifact.
    ///
    /// The caller binds the exact file and source digest. Unsupported or clipped
    /// metadata leaves supplemental planning unavailable for the entire file.
    /// A local export list adds no module routes when the file has no imports.
    /// Files with both local export lists and imports require binding proof.
    ///
    /// # Errors
    /// Returns an adapter error on allocation failure or cancellation.
    pub fn typescript_module_routes<'a>(
        &self,
        source: &'a [u8],
        remaining_facts: &mut usize,
        remaining_routes: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<Vec<TypeScriptModuleRoute<'a>>>, AdapterError> {
        self.collect_typescript_module_routes(
            source,
            remaining_facts,
            remaining_routes,
            false,
            cancellation,
        )
        .map(|routes| routes.map(|inventory| inventory.routes))
    }

    /// Reads complete routes for supplemental import and authored export planning.
    ///
    /// Mixed files only support authored recovery when their local export fields
    /// cannot forward an imported binding.
    ///
    /// # Errors
    /// Returns an adapter error on allocation failure or cancellation.
    pub fn typescript_module_route_inventory<'a>(
        &self,
        source: &'a [u8],
        remaining_facts: &mut usize,
        remaining_routes: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptModuleRoutes<'a>>, AdapterError> {
        self.collect_typescript_module_routes(
            source,
            remaining_facts,
            remaining_routes,
            true,
            cancellation,
        )
    }

    fn collect_typescript_module_routes<'a>(
        &self,
        source: &'a [u8],
        remaining_facts: &mut usize,
        remaining_routes: &mut usize,
        admit_independent_local_exports: bool,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptModuleRoutes<'a>>, AdapterError> {
        cancellation.check()?;
        if !self.parse_output.diagnostics().is_empty() {
            return Ok(None);
        }
        let facts = self.parse_output.facts();
        let Some(remaining) = remaining_facts.checked_sub(facts.len()) else {
            *remaining_facts = 0;
            return Ok(None);
        };
        *remaining_facts = remaining;
        let mut statements = Vec::new();
        let mut sources = Vec::new();
        let mut has_import = false;
        let mut has_local_export = false;
        let mut local_dependencies = LocalExportDependencies::default();
        for fact in facts {
            cancellation.check()?;
            has_import |= fact.kind() == SyntaxFactKind::Import;
            if admit_independent_local_exports {
                local_dependencies.record(fact)?;
            }
            let label = fact.syntax_kind().as_str();
            let starts_route = match label {
                "typescript.native_import.import" => Some((true, false, false)),
                "typescript.export_reexport_statement.signature" => Some((false, true, false)),
                "typescript.export_star_statement.signature"
                | "typescript.export_type_star_statement.signature" => Some((false, false, true)),
                "typescript.export_namespace_statement.signature"
                | "typescript.export_type_namespace_statement.signature" => {
                    Some((false, false, false))
                }
                "typescript.export_unsupported_statement.signature"
                | "typescript.export_unsupported_specifier.signature" => return Ok(None),
                "typescript.export_local_specifier.signature"
                | "typescript.export_type_specifier.signature" => {
                    has_local_export = true;
                    None
                }
                _ => None,
            };
            if let Some((import, named_export, wildcard_export)) = starts_route {
                let Some(remaining) = remaining_routes.checked_sub(1) else {
                    return Ok(None);
                };
                *remaining_routes = remaining;
                statements
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                statements.push((fact.span(), import, named_export, wildcard_export));
            } else if matches!(
                label,
                "typescript.import_source.signature" | "typescript.export_source.signature"
            ) {
                sources
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                sources.push((fact.span(), label == "typescript.import_source.signature"));
            }
        }
        if sources.len() != statements.len() {
            return Ok(None);
        }
        let import_closure = !has_local_export || !has_import;
        if !import_closure
            && (!admit_independent_local_exports
                || !local_dependencies.independent(source, cancellation)?)
        {
            return Ok(None);
        }
        statements.sort_unstable_by_key(|(span, ..)| (span.start_byte(), span.end_byte()));
        sources.sort_unstable_by_key(|(span, _)| (span.start_byte(), span.end_byte()));
        if statements
            .windows(2)
            .any(|pair| pair[0].0.end_byte() > pair[1].0.start_byte())
        {
            return Ok(None);
        }
        let mut routes = Vec::new();
        routes
            .try_reserve_exact(sources.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for ((statement, import, named_export, wildcard_export), (span, from_import)) in
            statements.into_iter().zip(sources)
        {
            cancellation.check()?;
            if statement.file() != self.file
                || span.file() != self.file
                || statement.start_byte() > span.start_byte()
                || span.end_byte() > statement.end_byte()
                || import != from_import
            {
                return Ok(None);
            }
            let (Ok(start), Ok(end)) = (
                usize::try_from(span.start_byte()),
                usize::try_from(span.end_byte()),
            ) else {
                return Ok(None);
            };
            let Some([open, value @ .., close]) = source.get(start..end) else {
                return Ok(None);
            };
            if !matches!(open, b'\'' | b'"')
                || open != close
                || value.is_empty()
                || value.len() > 256
                || value
                    .iter()
                    .any(|byte| byte.is_ascii_control() || matches!(byte, b'\\' | b'\'' | b'"'))
            {
                return Ok(None);
            }
            let Ok(module) = std::str::from_utf8(value) else {
                return Ok(None);
            };
            routes.push(TypeScriptModuleRoute {
                module,
                import: import.then_some(statement),
                named_export: named_export.then_some(statement),
                wildcard_export: wildcard_export.then_some(statement),
                module_span: span,
            });
        }
        Ok(Some(TypeScriptModuleRoutes {
            routes,
            import_closure,
            source_hash: self.content_hash,
            file: self.file,
        }))
    }
}

#[derive(Default)]
struct LocalExportDependencies {
    local_specifiers: Vec<SourceSpan>,
    export_names: Vec<SourceSpan>,
    import_fields: Vec<SourceSpan>,
    import_bindings: Vec<SourceSpan>,
    unsupported_import: bool,
}

impl LocalExportDependencies {
    fn record(&mut self, fact: &SyntaxFact) -> Result<(), AdapterError> {
        let label = fact.syntax_kind().as_str();
        self.unsupported_import |=
            fact.kind() == SyntaxFactKind::Import && label != "typescript.native_import.import";
        let spans = match label {
            "typescript.export_local_specifier.signature"
            | "typescript.export_type_specifier.signature" => &mut self.local_specifiers,
            "typescript.export_binding_name.signature" => &mut self.export_names,
            "typescript.import_default.signature"
            | "typescript.import_namespace.signature"
            | "typescript.import_specifier.signature" => &mut self.import_fields,
            "typescript.import_binding.declaration"
            | "typescript.type_import_binding.declaration" => &mut self.import_bindings,
            _ => return Ok(()),
        };
        spans
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        spans.push(fact.span());
        Ok(())
    }

    fn independent(
        mut self,
        source: &[u8],
        cancellation: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if self.unsupported_import || self.import_fields.len() != self.import_bindings.len() {
            return Ok(false);
        }
        for list in [&mut self.export_names, &mut self.import_bindings] {
            list.sort_unstable_by_key(|span| (span.start_byte(), span.end_byte()));
        }
        let mut imports = Vec::new();
        imports
            .try_reserve_exact(self.import_fields.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for span in self.import_fields {
            cancellation.check()?;
            let Some(name) = unique_binding(&self.import_bindings, span, source) else {
                return Ok(false);
            };
            imports.push(name);
        }
        imports.sort_unstable();
        for span in self.local_specifiers {
            cancellation.check()?;
            let Some(name) = unique_binding(&self.export_names, span, source) else {
                return Ok(false);
            };
            if imports.binary_search(&name).is_ok() {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn unique_binding<'a>(
    names: &[SourceSpan],
    field: SourceSpan,
    source: &'a [u8],
) -> Option<std::borrow::Cow<'a, str>> {
    let start = names.partition_point(|span| span.start_byte() < field.start_byte());
    let end = names.partition_point(|span| span.start_byte() < field.end_byte());
    let [span] = names.get(start..end)? else {
        return None;
    };
    if span.file() != field.file() || span.end_byte() > field.end_byte() {
        return None;
    }
    let text =
        std::str::from_utf8(source.get(
            usize::try_from(span.start_byte()).ok()?..usize::try_from(span.end_byte()).ok()?,
        )?)
        .ok()?;
    rootlight_adapter_sdk::canonical_ecmascript_identifier(text, 256)
}
