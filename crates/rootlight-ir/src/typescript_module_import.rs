//! Grammar-owned TypeScript module literals retained across native generations.
//! The claim identifies one import statement and its exact literal source range;
//! it grants neither package selection nor imported-name binding authority.

use rootlight_ids::{FactId, GenerationId, RepositoryId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};

/// Namespace for the exact native TypeScript import-source field.
pub const TYPESCRIPT_MODULE_IMPORT_NAMESPACE: &str = "rootlight.typescript_module_import";

/// Maximum decoded UTF-8 bytes retained for one module specifier.
pub const MAX_TYPESCRIPT_MODULE_SPECIFIER_BYTES: usize = 4 * 1024;

/// A native import statement's decoded module value and physical literal range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptModuleImport {
    /// Exact physical source range of the grammar's quoted module-source field.
    pub literal: SourceSpan,
    /// Strictly decoded scalar string value without path or package interpretation.
    pub module: String,
}

/// Invalid canonical shape, source ownership, or bounds of native import evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript module-import evidence")]
pub struct TypeScriptModuleImportError;

/// Encodes a native module field owned by one complete physical import statement.
///
/// # Errors
/// Rejects foreign ownership, empty or noncontained literal ranges, oversized
/// values, and unencodable payloads. The parser establishes the field's meaning;
/// this constructor authenticates its canonical shape rather than reparsing bytes.
pub fn new_typescript_module_import_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    import: &TypeScriptModuleImport,
) -> Result<ExtensionEnvelope, TypeScriptModuleImportError> {
    let span = source.span();
    if source.repository() != repository
        || source.generation() != generation
        || span.file() != import.literal.file()
        || span.start_byte() == span.end_byte()
        || import.literal.start_byte() == import.literal.end_byte()
        || import.literal.start_byte() < span.start_byte()
        || import.literal.end_byte() > span.end_byte()
        || import.module.len() > MAX_TYPESCRIPT_MODULE_SPECIFIER_BYTES
    {
        return Err(TypeScriptModuleImportError);
    }
    let payload = serde_json::to_string(import).map_err(|_| TypeScriptModuleImportError)?;
    let subject = FactRef::File(span.file());
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_MODULE_IMPORT_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        subject,
    ))
    .map_err(|_| TypeScriptModuleImportError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_module_import/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_MODULE_IMPORT_NAMESPACE.to_owned(),
        version: "1".to_owned(),
        criticality: ExtensionCriticality::Noncritical,
        payload,
        provenance,
        evidence: FactEvidence {
            source: Some(source),
            derivation: vec![subject],
        },
    })
}

/// Decodes and authenticates the native import envelope's exact canonical form.
///
/// # Errors
/// Rejects oversized, mutated, noncanonical, or unsupported envelopes. Decoding
/// does not promote a literal into a resolved local module or a package import.
pub fn decode_typescript_module_import_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptModuleImport, TypeScriptModuleImportError> {
    if envelope.namespace != TYPESCRIPT_MODULE_IMPORT_NAMESPACE
        || envelope.payload.len() > 32 * 1024
    {
        return Err(TypeScriptModuleImportError);
    }
    let import =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptModuleImportError)?;
    let expected = new_typescript_module_import_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptModuleImportError)?,
        &import,
    )?;
    if expected != *envelope {
        return Err(TypeScriptModuleImportError);
    }
    Ok(import)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, content_hash};

    fn envelope() -> ExtensionEnvelope {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        new_typescript_module_import_envelope(
            repository,
            generation,
            FactId::from_bytes([4; 20]),
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 30).unwrap(),
                content_hash(b"import {value} from './events';"),
                None,
            ),
            &TypeScriptModuleImport {
                literal: SourceSpan::new(file, 20, 29).unwrap(),
                module: "./events".to_owned(),
            },
        )
        .unwrap()
    }

    #[test]
    fn native_module_import_rejects_noncanonical_and_mutated_envelopes() {
        let original = envelope();
        assert_eq!(
            decode_typescript_module_import_envelope(&original)
                .unwrap()
                .module,
            "./events"
        );
        for mutate in [
            |value: &mut ExtensionEnvelope| value.version = "2".into(),
            |value: &mut ExtensionEnvelope| value.namespace = "unknown".into(),
            |value: &mut ExtensionEnvelope| value.criticality = ExtensionCriticality::Critical,
            |value: &mut ExtensionEnvelope| value.payload.push(' '),
            |value: &mut ExtensionEnvelope| value.payload = " ".repeat(32 * 1024 + 1),
            |value: &mut ExtensionEnvelope| value.evidence.derivation.clear(),
            |value: &mut ExtensionEnvelope| value.evidence.source = None,
            |value: &mut ExtensionEnvelope| value.id = FactId::from_bytes([9; 20]),
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_module_import_envelope(&changed).is_err());
        }
    }

    #[test]
    fn native_module_import_requires_bounded_literal_inside_its_import() {
        let original = envelope();
        let source = original.evidence.source.clone().unwrap();
        let mut import = decode_typescript_module_import_envelope(&original).unwrap();
        for literal in [
            SourceSpan::new(source.span().file(), 20, 31).unwrap(),
            SourceSpan::new(source.span().file(), 20, 20).unwrap(),
            SourceSpan::new(FileId::from_bytes([9; 20]), 20, 29).unwrap(),
        ] {
            import.literal = literal;
            assert!(
                new_typescript_module_import_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    source.clone(),
                    &import
                )
                .is_err()
            );
        }
        import = decode_typescript_module_import_envelope(&original).unwrap();
        import.module = "x".repeat(MAX_TYPESCRIPT_MODULE_SPECIFIER_BYTES + 1);
        assert!(
            new_typescript_module_import_envelope(
                original.repository,
                original.generation,
                original.provenance,
                source,
                &import
            )
            .is_err()
        );
    }
}
