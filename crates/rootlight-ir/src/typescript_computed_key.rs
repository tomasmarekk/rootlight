//! Parser-owned local bindings for written TypeScript computed type members.
//! Source-declaration identity stays separate from the declared unique-symbol key.

use rootlight_ids::{FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};

/// Namespace for a same-file, declared unique-symbol computed-key binding.
pub const TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE: &str =
    "rootlight.typescript_computed_key_binding";

/// Maximum encoded bytes for this fixed-shape proof payload.
pub const MAX_TYPESCRIPT_COMPUTED_KEY_BINDING_BYTES: usize = 4096;

/// A source-owned Field's exact local binding to an ambient unique-symbol Variable.
///
/// The producer certifies a complete clean external module, one unescaped ambient
/// `const` declarator with no initializer, its explicit unique-symbol annotation,
/// and absence of competing raw binders, writes and dynamic-scope barriers. This
/// version proves neither imported bindings nor runtime Symbol values. Consumers
/// join these spans to actual retained Definitions and the resolved key Reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptComputedKeyBinding {
    /// Existing source-declaration Field; its identity is not rewritten by proof.
    pub field: SymbolId,
    /// Actual same-file Variable for the declared unique-symbol key.
    pub target: SymbolId,
    /// Complete bracketed NAME, including its authored whitespace.
    pub bracketed_name: SourceSpan,
    /// Inner identifier Reference, strictly inside the brackets.
    pub key_use: SourceSpan,
    /// Complete variable_declarator, excluding ambient/export/const wrappers.
    pub declaration: SourceSpan,
    /// The Variable's own identifier Definition.
    pub declaration_name: SourceSpan,
    /// Exact predefined_type node for the explicit unique-symbol annotation.
    pub unique_symbol_annotation: SourceSpan,
}

/// Invalid, noncanonical or unsupported local computed-key evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript computed-key binding evidence")]
pub struct TypeScriptComputedKeyBindingError;

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && inner.start_byte() < inner.end_byte()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

/// Encodes one parser-certified local binding under the property's FULL source.
///
/// This authenticates canonical shape and ownership; the authorized producer
/// establishes the lexical/annotation meaning documented on the payload. No
/// mutable occurrence FactId is embedded: consumers use exact source witnesses.
///
/// # Errors
/// Rejects foreign ownership, empty/cross-file or overlapping witnesses,
/// inconsistent nesting, oversized payloads and serialization failures.
pub fn new_typescript_computed_key_binding_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    binding: &TypeScriptComputedKeyBinding,
) -> Result<ExtensionEnvelope, TypeScriptComputedKeyBindingError> {
    let full = source.span();
    if source.repository() != repository
        || source.generation() != generation
        || binding.field == binding.target
        || !contains(full, binding.bracketed_name)
        || binding.bracketed_name == full
        || !contains(binding.bracketed_name, binding.key_use)
        || binding.key_use.start_byte() <= binding.bracketed_name.start_byte()
        || binding.key_use.end_byte() >= binding.bracketed_name.end_byte()
        || binding.declaration.file() != full.file()
        || !contains(binding.declaration, binding.declaration_name)
        || !contains(binding.declaration, binding.unique_symbol_annotation)
        || binding.declaration_name.end_byte() >= binding.unique_symbol_annotation.start_byte()
        || binding.declaration.end_byte() > full.start_byte()
    {
        return Err(TypeScriptComputedKeyBindingError);
    }
    let payload = serde_json::to_string(binding).map_err(|_| TypeScriptComputedKeyBindingError)?;
    if payload.len() > MAX_TYPESCRIPT_COMPUTED_KEY_BINDING_BYTES {
        return Err(TypeScriptComputedKeyBindingError);
    }
    let mut derivation = vec![
        FactRef::File(full.file()),
        FactRef::Entity(binding.field),
        FactRef::Entity(binding.target),
    ];
    // Document normalization sorts evidence; hash the same canonical order so
    // symbol ID ordering cannot invalidate a retained binding envelope.
    derivation.sort_unstable();
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptComputedKeyBindingError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_computed_key_binding/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE.to_owned(),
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

/// Decodes and authenticates the exact canonical local-key envelope.
///
/// # Errors
/// Rejects unsupported versions, unknown fields, bounds violations and any
/// mutation of source, identity, provenance, payload or derivation. Decoding alone
/// does not establish producer trust or prove a matching retained target record.
pub fn decode_typescript_computed_key_binding_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptComputedKeyBinding, TypeScriptComputedKeyBindingError> {
    if envelope.namespace != TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE
        || envelope.payload.len() > MAX_TYPESCRIPT_COMPUTED_KEY_BINDING_BYTES
    {
        return Err(TypeScriptComputedKeyBindingError);
    }
    let value =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptComputedKeyBindingError)?;
    let expected = new_typescript_computed_key_binding_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptComputedKeyBindingError)?,
        &value,
    )?;
    if expected != *envelope {
        return Err(TypeScriptComputedKeyBindingError);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, content_hash};

    fn fixture() -> ExtensionEnvelope {
        let file = FileId::from_bytes([3; 20]);
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        new_typescript_computed_key_binding_envelope(
            repository,
            generation,
            FactId::from_bytes([4; 20]),
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 60, 76).unwrap(),
                content_hash(b"file"),
                None,
            ),
            &TypeScriptComputedKeyBinding {
                field: SymbolId::from_bytes([5; 20]),
                target: SymbolId::from_bytes([6; 20]),
                bracketed_name: SourceSpan::new(file, 60, 65).unwrap(),
                key_use: SourceSpan::new(file, 61, 64).unwrap(),
                declaration: SourceSpan::new(file, 20, 39).unwrap(),
                declaration_name: SourceSpan::new(file, 20, 23).unwrap(),
                unique_symbol_annotation: SourceSpan::new(file, 26, 39).unwrap(),
            },
        )
        .unwrap()
    }

    #[test]
    fn local_key_codec_authenticates_every_envelope_component() {
        let original = fixture();
        let value = decode_typescript_computed_key_binding_envelope(&original).unwrap();
        assert_eq!(
            original.evidence.derivation,
            vec![
                FactRef::File(value.key_use.file()),
                FactRef::Entity(value.field),
                FactRef::Entity(value.target)
            ]
        );
        for mutate in [
            |e: &mut ExtensionEnvelope| e.namespace = "foreign".into(),
            |e: &mut ExtensionEnvelope| e.version = "2".into(),
            |e: &mut ExtensionEnvelope| e.criticality = ExtensionCriticality::Critical,
            |e: &mut ExtensionEnvelope| e.id = FactId::from_bytes([9; 20]),
            |e: &mut ExtensionEnvelope| e.provenance = FactId::from_bytes([9; 20]),
            |e: &mut ExtensionEnvelope| e.evidence.source = None,
            |e: &mut ExtensionEnvelope| e.evidence.derivation.pop().map(|_| ()).unwrap(),
            |e: &mut ExtensionEnvelope| e.payload.push(' '),
            |e: &mut ExtensionEnvelope| {
                e.payload = " ".repeat(MAX_TYPESCRIPT_COMPUTED_KEY_BINDING_BYTES + 1)
            },
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_computed_key_binding_envelope(&changed).is_err());
        }
        let mut unknown: serde_json::Value = serde_json::from_str(&original.payload).unwrap();
        unknown["untrusted"] = true.into();
        let mut changed = original.clone();
        changed.payload = serde_json::to_string(&unknown).unwrap();
        assert!(decode_typescript_computed_key_binding_envelope(&changed).is_err());
    }

    #[test]
    fn local_key_codec_rejects_cross_file_and_malformed_witnesses() {
        let original = fixture();
        let source = original.evidence.source.clone().unwrap();
        let value = decode_typescript_computed_key_binding_envelope(&original).unwrap();
        for mutate in [
            |v: &mut TypeScriptComputedKeyBinding| v.field = v.target,
            |v: &mut TypeScriptComputedKeyBinding| v.key_use = v.bracketed_name,
            |v: &mut TypeScriptComputedKeyBinding| {
                v.key_use = SourceSpan::new(v.key_use.file(), 61, 61).unwrap()
            },
            |v: &mut TypeScriptComputedKeyBinding| {
                v.bracketed_name = SourceSpan::new(v.key_use.file(), 60, 80).unwrap()
            },
            |v: &mut TypeScriptComputedKeyBinding| {
                v.declaration = SourceSpan::new(v.key_use.file(), 20, 70).unwrap()
            },
            |v: &mut TypeScriptComputedKeyBinding| {
                v.declaration_name = SourceSpan::new(v.key_use.file(), 20, 30).unwrap()
            },
            |v: &mut TypeScriptComputedKeyBinding| {
                v.unique_symbol_annotation =
                    SourceSpan::new(FileId::from_bytes([9; 20]), 26, 39).unwrap()
            },
        ] {
            let mut changed = value;
            mutate(&mut changed);
            assert!(
                new_typescript_computed_key_binding_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    source.clone(),
                    &changed
                )
                .is_err()
            );
        }
        assert!(
            new_typescript_computed_key_binding_envelope(
                RepositoryId::from_bytes([9; 16]),
                original.generation,
                original.provenance,
                source.clone(),
                &value
            )
            .is_err()
        );
        assert!(
            new_typescript_computed_key_binding_envelope(
                original.repository,
                GenerationId::from_bytes([9; 20]),
                original.provenance,
                source,
                &value
            )
            .is_err()
        );
    }
}
