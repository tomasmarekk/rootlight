//! Retains physical module-route metadata for bounded TypeScript supplemental planning.
//! The project adapter still supplies binding and export authority from the full bytes.

use super::*;

/// One exact native module specifier from an untruncated TypeScript parse.
#[derive(Debug, Clone, Copy)]
pub struct TypeScriptModuleRoute<'a> {
    /// The unescaped module text in the authenticated source.
    pub module: &'a str,
    /// The enclosing native static import. Export routes have no import span.
    pub import: Option<SourceSpan>,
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
        for fact in facts {
            cancellation.check()?;
            has_import |= fact.kind() == SyntaxFactKind::Import;
            let label = fact.syntax_kind().as_str();
            let starts_route = match label {
                "typescript.native_import.import" => Some(true),
                "typescript.export_reexport_statement.signature"
                | "typescript.export_star_statement.signature"
                | "typescript.export_type_star_statement.signature"
                | "typescript.export_namespace_statement.signature"
                | "typescript.export_type_namespace_statement.signature" => Some(false),
                "typescript.export_unsupported_statement.signature"
                | "typescript.export_unsupported_specifier.signature" => return Ok(None),
                "typescript.export_local_specifier.signature"
                | "typescript.export_type_specifier.signature" => {
                    has_local_export = true;
                    None
                }
                _ => None,
            };
            if let Some(import) = starts_route {
                let Some(remaining) = remaining_routes.checked_sub(1) else {
                    return Ok(None);
                };
                *remaining_routes = remaining;
                statements
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                statements.push((fact.span(), import));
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
        if (has_local_export && has_import) || sources.len() != statements.len() {
            return Ok(None);
        }
        statements.sort_unstable_by_key(|(span, _)| (span.start_byte(), span.end_byte()));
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
        for ((statement, import), (span, from_import)) in statements.into_iter().zip(sources) {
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
            });
        }
        Ok(Some(routes))
    }
}
