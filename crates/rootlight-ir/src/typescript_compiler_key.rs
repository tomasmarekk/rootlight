//! Cross-file computed-key observations linked to an existing compiler module proof.
//!
//! Canonical source witnesses preserve the authored Field and imported Variable.
//! Compiler trust, lexical joins and selected-program authority are consumer checks.

use rootlight_ids::{FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};

/// Namespace for a compiler-backed imported computed-key observation.
pub const TYPESCRIPT_COMPILER_KEY_NAMESPACE: &str = "rootlight.typescript_compiler_key";
/// Maximum encoded payload bytes for one imported key observation.
pub const MAX_TYPESCRIPT_COMPILER_KEY_BYTES: usize = 16 * 1024;

/// Physical import and declaration witnesses for a source-owned computed Field.
///
/// This separate profile preserves the existing same-file binding contract. The
/// module-proof parent owns the captured programs and packet provenance; decoding
/// this value does not evaluate a key or authorize an imported-name binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerKey {
    /// Existing source-owned computed Field; its identity remains unchanged.
    pub field: SymbolId,
    /// Actual Variable declared in the selected imported module.
    pub target: SymbolId,
    /// Complete physical bracketed NAME, including brackets.
    pub bracketed_name: SourceSpan,
    /// Inner identifier Reference strictly inside the bracketed NAME.
    pub key_use: SourceSpan,
    /// Complete import statement in the property's physical source file.
    pub import_statement: SourceRef,
    /// Complete named import specifier, including an authored type modifier or alias.
    pub import_specifier: SourceRef,
    /// Import-local identifier, possibly equal to the imported-name span.
    pub import_local_name: SourceRef,
    /// Authored imported identifier, separate from an alias's local identifier.
    pub imported_name_span: SourceRef,
    /// Exact local binding spelling, independently checked by the consumer.
    pub local_name: String,
    /// Exact exported binding spelling, independently checked by the consumer.
    pub imported_name: String,
    /// Complete target variable_declarator in a different physical file.
    pub declaration: SourceRef,
    /// Target Variable's own identifier Definition.
    pub declaration_name: SourceRef,
    /// Exact explicit unique-symbol annotation in the target declaration.
    pub unique_symbol_annotation: SourceRef,
    /// Existing typed compiler-module proof for the exact import statement.
    pub module_proof: FactId,
    /// Explicit selected programs agreeing on the imported key target.
    pub profiles: Vec<String>,
}

/// Invalid, noncanonical, foreign or over-budget imported-key observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript compiler key evidence")]
pub struct TypeScriptCompilerKeyError;

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && inner.start_byte() < inner.end_byte()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn same_snapshot(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.span().file() == inner.span().file() && outer.content_hash() == inner.content_hash()
}

fn nested(outer: &SourceRef, inner: &SourceRef) -> bool {
    same_snapshot(outer, inner)
        && contains(outer.span(), inner.span())
        && outer.span() != inner.span()
}

fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

/// Encodes an imported-key observation under the property's complete FULL source.
///
/// The six derivation parents bind both files, both symbols, the module proof and
/// compiler provenance. Shared NAME/FULL starts and semicolonless import ends are
/// valid proper containment; the key identifier stays strictly inside brackets.
///
/// # Errors
/// Rejects foreign sources, overlapping or noncontained witnesses, empty/duplicate
/// profiles, invalid names, oversized payloads or serialization failures.
pub fn new_typescript_compiler_key_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    proof: &TypeScriptCompilerKey,
) -> Result<ExtensionEnvelope, TypeScriptCompilerKeyError> {
    let full = source.span();
    let sources = [
        &source,
        &proof.import_statement,
        &proof.import_specifier,
        &proof.import_local_name,
        &proof.imported_name_span,
        &proof.declaration,
        &proof.declaration_name,
        &proof.unique_symbol_annotation,
    ];
    if sources
        .iter()
        .any(|s| s.repository() != repository || s.generation() != generation)
        || full.start_byte() == full.end_byte()
        || proof.field == proof.target
        || proof.module_proof == provenance
        || !contains(full, proof.bracketed_name)
        || full == proof.bracketed_name
        || !contains(proof.bracketed_name, proof.key_use)
        || proof.key_use.start_byte() <= proof.bracketed_name.start_byte()
        || proof.key_use.end_byte() >= proof.bracketed_name.end_byte()
        || !same_snapshot(&source, &proof.import_statement)
        || !nested(&proof.import_statement, &proof.import_specifier)
        || !nested(&proof.import_statement, &proof.import_local_name)
        || !nested(&proof.import_statement, &proof.imported_name_span)
        || proof.declaration.span().file() == full.file()
        || !nested(&proof.declaration, &proof.declaration_name)
        || !nested(&proof.declaration, &proof.unique_symbol_annotation)
        || proof.declaration_name.span().end_byte()
            >= proof.unique_symbol_annotation.span().start_byte()
        || !label(&proof.local_name)
        || !label(&proof.imported_name)
        || proof.profiles.is_empty()
        || proof.profiles.len() > 16
        || proof.profiles.iter().any(|id| {
            !label(id)
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    {
        return Err(TypeScriptCompilerKeyError);
    }
    let local = proof.import_local_name.span();
    let imported = proof.imported_name_span.span();
    if local != imported
        && local.start_byte() < imported.end_byte()
        && imported.start_byte() < local.end_byte()
    {
        return Err(TypeScriptCompilerKeyError);
    }
    let mut proof = proof.clone();
    proof.profiles.sort_unstable();
    if proof.profiles.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(TypeScriptCompilerKeyError);
    }
    let payload = serde_json::to_string(&proof).map_err(|_| TypeScriptCompilerKeyError)?;
    if payload.len() > MAX_TYPESCRIPT_COMPILER_KEY_BYTES {
        return Err(TypeScriptCompilerKeyError);
    }
    let mut derivation = vec![
        FactRef::File(full.file()),
        FactRef::File(proof.declaration.span().file()),
        FactRef::Entity(proof.field),
        FactRef::Entity(proof.target),
        FactRef::Fact(proof.module_proof),
        FactRef::Fact(provenance),
    ];
    derivation.sort_unstable();
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_COMPILER_KEY_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptCompilerKeyError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_compiler_key/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_COMPILER_KEY_NAMESPACE.to_owned(),
        version: "1".to_owned(),
        criticality: ExtensionCriticality::Noncritical,
        payload,
        provenance,
        evidence: FactEvidence {
            source: Some(source),
            derivation,
        },
    })
}

/// Decodes and rebuilds every canonical payload, source and parent identity field.
///
/// # Errors
/// Rejects unsupported shape/version, unknown fields, invalid witnesses or any
/// mutation. Compiler/provenance trust and actual record joins remain separate.
pub fn decode_typescript_compiler_key_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptCompilerKey, TypeScriptCompilerKeyError> {
    if envelope.namespace != TYPESCRIPT_COMPILER_KEY_NAMESPACE
        || envelope.version != "1"
        || envelope.payload.len() > MAX_TYPESCRIPT_COMPILER_KEY_BYTES
    {
        return Err(TypeScriptCompilerKeyError);
    }
    let proof = serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptCompilerKeyError)?;
    let expected = new_typescript_compiler_key_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptCompilerKeyError)?,
        &proof,
    )?;
    if expected != *envelope {
        return Err(TypeScriptCompilerKeyError);
    }
    Ok(proof)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rootlight_ids::{FileId, content_hash};

    pub(crate) fn fixture() -> ExtensionEnvelope {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let source = |file, start, end| {
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(FileId::from_bytes([file; 20]), start, end).unwrap(),
                content_hash(&[file]),
                None,
            )
        };
        let proof = TypeScriptCompilerKey {
            field: SymbolId::from_bytes([5; 20]),
            target: SymbolId::from_bytes([6; 20]),
            bracketed_name: source(3, 60, 65).span(),
            key_use: source(3, 61, 64).span(),
            import_statement: source(3, 0, 40),
            import_specifier: source(3, 26, 40),
            import_local_name: source(3, 17, 20),
            imported_name_span: source(3, 17, 20),
            local_name: "Key".to_owned(),
            imported_name: "Key".to_owned(),
            declaration: source(9, 20, 43),
            declaration_name: source(9, 20, 23),
            unique_symbol_annotation: source(9, 26, 43),
            module_proof: FactId::from_bytes([7; 20]),
            profiles: vec!["types".to_owned(), "src".to_owned()],
        };
        new_typescript_compiler_key_envelope(
            repository,
            generation,
            FactId::from_bytes([4; 20]),
            source(3, 60, 76),
            &proof,
        )
        .unwrap()
    }

    #[test]
    fn compiler_key_codec_authenticates_payload_sources_and_exact_six_parents() {
        let original = fixture();
        let proof = decode_typescript_compiler_key_envelope(&original).unwrap();
        assert_eq!(proof.profiles, ["src", "types"]);
        assert_eq!(original.evidence.derivation.len(), 6);
        assert!(
            original
                .evidence
                .derivation
                .contains(&FactRef::Fact(proof.module_proof))
        );
        assert!(
            original
                .evidence
                .derivation
                .contains(&FactRef::Fact(original.provenance))
        );
        for mutate in [
            |e: &mut ExtensionEnvelope| e.version = "2".into(),
            |e: &mut ExtensionEnvelope| e.namespace = "unknown".into(),
            |e: &mut ExtensionEnvelope| e.payload.push(' '),
            |e: &mut ExtensionEnvelope| e.id = FactId::from_bytes([99; 20]),
            |e: &mut ExtensionEnvelope| e.evidence.derivation.pop().map(|_| ()).unwrap(),
            |e: &mut ExtensionEnvelope| e.evidence.source = None,
            |e: &mut ExtensionEnvelope| e.provenance = FactId::from_bytes([99; 20]),
            |e: &mut ExtensionEnvelope| e.criticality = ExtensionCriticality::Critical,
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_compiler_key_envelope(&changed).is_err());
        }
        let mut changed = original;
        let mut value: serde_json::Value = serde_json::from_str(&changed.payload).unwrap();
        value["verified"] = true.into();
        changed.payload = serde_json::to_string(&value).unwrap();
        assert!(decode_typescript_compiler_key_envelope(&changed).is_err());
    }

    #[test]
    fn compiler_key_codec_refuses_cross_snapshot_overlap_and_profile_substitution() {
        let original = fixture();
        let proof = decode_typescript_compiler_key_envelope(&original).unwrap();
        for mutate in [
            |p: &mut TypeScriptCompilerKey| p.field = p.target,
            |p: &mut TypeScriptCompilerKey| p.key_use = p.bracketed_name,
            |p: &mut TypeScriptCompilerKey| p.import_local_name = p.import_statement.clone(),
            |p: &mut TypeScriptCompilerKey| {
                p.import_specifier = SourceRef::new(
                    p.import_specifier.repository(),
                    GenerationId::from_bytes([99; 20]),
                    p.import_specifier.span(),
                    p.import_specifier.content_hash(),
                    None,
                )
            },
            |p: &mut TypeScriptCompilerKey| {
                p.unique_symbol_annotation = SourceRef::new(
                    p.declaration.repository(),
                    p.declaration.generation(),
                    p.unique_symbol_annotation.span(),
                    content_hash(b"stale"),
                    None,
                )
            },
            |p: &mut TypeScriptCompilerKey| p.declaration_name = p.unique_symbol_annotation.clone(),
            |p: &mut TypeScriptCompilerKey| p.profiles.push(p.profiles[0].clone()),
            |p: &mut TypeScriptCompilerKey| p.profiles = vec!["x".repeat(257)],
            |p: &mut TypeScriptCompilerKey| p.local_name = "key\n".to_owned(),
        ] {
            let mut changed = proof.clone();
            mutate(&mut changed);
            assert!(
                new_typescript_compiler_key_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    original.evidence.source.clone().unwrap(),
                    &changed
                )
                .is_err()
            );
        }
        let mut aliased = proof;
        aliased.imported_name_span = SourceRef::new(
            original.repository,
            original.generation,
            SourceSpan::new(aliased.import_local_name.span().file(), 10, 13).unwrap(),
            aliased.import_statement.content_hash(),
            None,
        );
        aliased.imported_name = "ExportedKey".to_owned();
        assert!(
            new_typescript_compiler_key_envelope(
                original.repository,
                original.generation,
                original.provenance,
                original.evidence.source.unwrap(),
                &aliased
            )
            .is_ok()
        );
    }
}
