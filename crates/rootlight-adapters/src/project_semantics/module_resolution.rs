//! Compatibility surface for declarative ECMAScript project lookup.
//! The resolver owns the single parser so native and project consumers cannot
//! disagree about configuration spelling or repository path normalization.

use super::{
    SemanticProjectLanguage, module_path_matches, repository_relative_dynamic_specifier,
    resolve_relative_module,
};
use rootlight_ids::FileId;
use rootlight_resolve::{ProjectModuleLanguage, ProjectModuleResolution};

/// Source-verified project-local paths used by project analysis.
#[derive(Default)]
pub struct ModuleResolution(ProjectModuleResolution);

impl ModuleResolution {
    /// Reads the legacy manifest without changing project-analysis selection.
    #[must_use]
    pub fn from_manifest(manifest: &[u8], language: SemanticProjectLanguage) -> Self {
        let language = match language {
            SemanticProjectLanguage::TypeScript => ProjectModuleLanguage::TypeScript,
            SemanticProjectLanguage::JavaScript => ProjectModuleLanguage::JavaScript,
            _ => return Self::default(),
        };
        Self(ProjectModuleResolution::from_manifest(manifest, language))
    }

    /// Returns the same configured path priority as the preceding project API.
    #[must_use]
    pub fn candidates(&self, current_path: &str, module: &str) -> Option<Vec<String>> {
        self.0.candidates(current_path, module)
    }

    /// Admits repository-relative literals and authored project mappings.
    #[must_use]
    pub fn supports_dynamic_specifier(&self, current_path: &str, module: &str) -> bool {
        repository_relative_dynamic_specifier(current_path, module)
            || self.candidates(current_path, module).is_some()
    }

    /// Selects the native TypeScript module files over a caller-supplied path frame.
    ///
    /// Configured lookup stops at the first route containing primary matches or a
    /// declaration fallback, even when that route is ambiguous. Calls to charge
    /// reserve one full pass over the caller's path frame per attempted route.
    ///
    /// # Errors
    /// Returns the caller's charge failure before scanning that route.
    pub fn typescript_native_targets<'a, E>(
        &self,
        current_path: &str,
        module: &str,
        paths: impl Iterator<Item = (FileId, &'a str)> + Clone,
        mut charge: impl FnMut() -> Result<(), E>,
    ) -> Result<Vec<FileId>, E> {
        let declaration_lookup = !module.ends_with(".d.ts");
        let mut select = |stem: &str, declarations: &[String]| {
            charge()?;
            let mut targets = Vec::new();
            let mut declaration = None;
            let mut competing_declarations = false;
            for (file, path) in paths.clone() {
                if module_path_matches(stem, path) {
                    targets.push(file);
                } else if path.ends_with(".d.ts") && declarations.iter().any(|entry| entry == path)
                {
                    competing_declarations |= declaration.replace(file).is_some();
                }
            }
            Ok::<_, E>(if !targets.is_empty() {
                Some(targets)
            } else if competing_declarations {
                Some(Vec::new())
            } else {
                declaration.map(|file| vec![file])
            })
        };
        if let Some(candidates) = self.candidates(current_path, module) {
            for candidate in candidates {
                let declarations = if declaration_lookup {
                    rootlight_resolve::typescript_module_source_paths(candidate.clone(), false)
                } else {
                    None
                };
                if let Some(targets) =
                    select(&candidate, declarations.as_deref().unwrap_or_default())?
                {
                    return Ok(targets);
                }
            }
            return Ok(Vec::new());
        }
        let declarations = if declaration_lookup {
            rootlight_resolve::typescript_relative_source_paths(current_path, module)
        } else {
            None
        };
        Ok(select(
            &resolve_relative_module(current_path, module),
            declarations.as_deref().unwrap_or_default(),
        )?
        .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_wrapper_preserves_language_selection_and_legacy_fallback() {
        let content =
            r#"{"compilerOptions":{"baseUrl":".","paths":{"shared/*":["src/shared/*"]}}}"#;
        let nested = r#"{"extends":"../tsconfig.json","compilerOptions":{"types":["node"]}}"#;
        let encoded = serde_json::json!({"configs":[
            {"path":"tsconfig.json","content_hash":rootlight_ids::content_hash(content.as_bytes()),"content":content},
            {"path":"test/tsconfig.json","content_hash":rootlight_ids::content_hash(nested.as_bytes()),"content":nested}
        ]});
        let mut manifest = b"compatibility-fixture".to_vec();
        manifest.extend_from_slice(super::super::PROJECT_MODULE_RESOLUTION_MARKER);
        manifest.extend_from_slice(&serde_json::to_vec(&encoded).unwrap());
        let resolution =
            ModuleResolution::from_manifest(&manifest, SemanticProjectLanguage::TypeScript);
        assert_eq!(
            resolution.candidates("test/main.ts", "shared/value"),
            Some(vec!["src/shared/value".to_owned()])
        );
        assert_eq!(resolution.candidates("src/main.ts", "./value"), None);
        assert_eq!(
            ModuleResolution::from_manifest(&manifest, SemanticProjectLanguage::Rust)
                .candidates("src/main.rs", "shared/value"),
            None
        );
    }
}
