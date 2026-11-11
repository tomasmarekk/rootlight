//! Compatibility surface for declarative ECMAScript project lookup.
//! The resolver owns the single parser so native and project consumers cannot
//! disagree about configuration spelling or repository path normalization.

use super::SemanticProjectLanguage;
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
