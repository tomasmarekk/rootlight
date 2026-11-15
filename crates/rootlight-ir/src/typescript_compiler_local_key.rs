//! Compiler-inferred local unique-symbol types identify source-owned object keys.
//! Current repository Variables remain the binding targets; external constructor
//! witnesses authenticate type context without asserting an executed Symbol value.

use rootlight_ids::{ContentHash, FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
    TypeScriptCompilerLibraryKeyProfile, TypeScriptCompilerLibrarySpan,
};

/// Namespace for a selected-program local inferred unique-symbol key certificate.
pub const TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE: &str = "rootlight.typescript_compiler_local_key";
/// Maximum serialized payload for one local-key certificate.
pub const MAX_TYPESCRIPT_COMPILER_LOCAL_KEY_BYTES: usize = 16 * 1024;

/// Exact local binding and compiler-library context for an existing computed Field.
///
/// The checker selects one same-file const Variable and its inferred unique-symbol
/// type. There is deliberately no fabricated explicit annotation or runtime value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerLocalKey {
    /// Existing source-owned computed Field, with unchanged identity.
    pub field: SymbolId,
    /// Existing same-file Variable selected by the checker.
    pub target: SymbolId,
    /// Complete physical bracketed NAME, including brackets.
    pub bracketed_name: SourceSpan,
    /// Exact identifier Reference strictly inside the brackets.
    pub key_use: SourceSpan,
    /// Authored key identifier spelling, independently checked by consumers.
    pub name: String,
    /// Complete native variable_declarator selected for the key.
    pub declaration: SourceRef,
    /// Actual Variable identifier NAME.
    pub declaration_name: SourceRef,
    /// Complete direct Symbol call initializer.
    pub initializer: SourceRef,
    /// Actual bare Symbol callee inside the initializer.
    pub callee: SourceRef,
    /// Global Symbol receiver's authenticated library variable declaration.
    pub receiver_declaration: TypeScriptCompilerLibrarySpan,
    /// Actual Symbol NAME in that library declaration.
    pub receiver_name: TypeScriptCompilerLibrarySpan,
    /// Explicit SymbolConstructor type in that library declaration.
    pub receiver_type: TypeScriptCompilerLibrarySpan,
    /// Current generation-neutral inventory of all indexed files.
    pub inventory: ContentHash,
    /// Exact configured compiler capture/provider context.
    pub context: ContentHash,
    /// Exact authenticated compiler/interpreter/driver bundle.
    pub bundle: ContentHash,
    /// Every applicable selected program agreeing on the local binding and type.
    pub profiles: Vec<TypeScriptCompilerLibraryKeyProfile>,
}

/// Invalid, noncanonical, foreign or over-budget local-key certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript compiler local key evidence")]
pub struct TypeScriptCompilerLocalKeyError;

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && inner.start_byte() < inner.end_byte()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn owned(source: &SourceRef, repository: RepositoryId, generation: GenerationId) -> bool {
    source.repository() == repository
        && source.generation() == generation
        && source.span().start_byte() < source.span().end_byte()
}

fn nested(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.content_hash() == inner.content_hash()
        && contains(outer.span(), inner.span())
        && outer.span() != inner.span()
}

fn valid_library_span(span: &TypeScriptCompilerLibrarySpan) -> bool {
    let Some(name) = span.path.strip_prefix("/__rootlight_tool__/lib/") else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 256
        && name.ends_with(".d.ts")
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && span.start < span.end
        && span.end <= 1024 * 1024
}

fn nested_library(
    outer: &TypeScriptCompilerLibrarySpan,
    inner: &TypeScriptCompilerLibrarySpan,
) -> bool {
    outer.path == inner.path
        && outer.content_hash == inner.content_hash
        && outer.start <= inner.start
        && inner.end <= outer.end
        && (outer.start != inner.start || outer.end != inner.end)
}

/// Encodes one compiler-selected local-key certificate under the Field FULL source.
///
/// Pass complete capture packet parents plus compiler provenance. Canonical parents
/// add both existing symbols and current physical source/configuration files, never
/// library entities. Declaration NAME precedes its initializer, with the callee
/// properly inside; no ordering relative to the key use is imposed because a
/// closure may bind a constant declared later in its enclosing scope.
///
/// # Errors
/// Rejects foreign/inconsistent snapshots, invalid geometry or library paths,
/// duplicate profiles, absent provenance parents or exceeded protocol limits.
pub fn new_typescript_compiler_local_key_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    proof: &TypeScriptCompilerLocalKey,
    parents: &[FactRef],
) -> Result<ExtensionEnvelope, TypeScriptCompilerLocalKeyError> {
    let full = source.span();
    let references = [
        &proof.declaration,
        &proof.declaration_name,
        &proof.initializer,
        &proof.callee,
    ];
    let library = [
        &proof.receiver_declaration,
        &proof.receiver_name,
        &proof.receiver_type,
    ];
    if !owned(&source, repository, generation)
        || proof.field == proof.target
        || !contains(full, proof.bracketed_name)
        || full == proof.bracketed_name
        || !contains(proof.bracketed_name, proof.key_use)
        || proof.key_use.start_byte() <= proof.bracketed_name.start_byte()
        || proof.key_use.end_byte() >= proof.bracketed_name.end_byte()
        || proof.name.is_empty()
        || proof.name.len() > 256
        || proof.name.chars().any(char::is_control)
        || references.iter().any(|witness| {
            !owned(witness, repository, generation)
                || witness.span().file() != full.file()
                || witness.content_hash() != source.content_hash()
        })
        || !nested(&proof.declaration, &proof.declaration_name)
        || !nested(&proof.declaration, &proof.initializer)
        || proof.declaration_name.span().end_byte() >= proof.initializer.span().start_byte()
        || !nested(&proof.initializer, &proof.callee)
        || library.iter().any(|span| !valid_library_span(span))
        || !nested_library(&proof.receiver_declaration, &proof.receiver_name)
        || !nested_library(&proof.receiver_declaration, &proof.receiver_type)
        || proof.receiver_name.end >= proof.receiver_type.start
        || proof.profiles.is_empty()
        || proof.profiles.len() > 16
        || parents.len() > 512
        || !parents.contains(&FactRef::Fact(provenance))
        || proof.profiles.iter().any(|profile| {
            profile.id.is_empty()
                || profile.id.len() > 256
                || !profile
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || profile.configuration_sources.is_empty()
                || profile.configuration_sources.len() > 128
                || profile.configuration_sources.iter().any(|witness| {
                    !owned(witness, repository, generation) || witness.span().start_byte() != 0
                })
        })
    {
        return Err(TypeScriptCompilerLocalKeyError);
    }
    let mut proof = proof.clone();
    proof.profiles.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    if proof
        .profiles
        .windows(2)
        .any(|pair| pair[0].id == pair[1].id)
    {
        return Err(TypeScriptCompilerLocalKeyError);
    }
    let mut derivation = parents.to_vec();
    derivation.extend([
        FactRef::Entity(proof.field),
        FactRef::Entity(proof.target),
        FactRef::File(full.file()),
    ]);
    for profile in &mut proof.profiles {
        profile.configuration_sources.sort_unstable();
        profile.configuration_sources.dedup();
        derivation.extend(
            profile
                .configuration_sources
                .iter()
                .map(|witness| FactRef::File(witness.span().file())),
        );
    }
    derivation.sort_unstable();
    derivation.dedup();
    if derivation.len() > 512 {
        return Err(TypeScriptCompilerLocalKeyError);
    }
    let payload = serde_json::to_string(&proof).map_err(|_| TypeScriptCompilerLocalKeyError)?;
    if payload.len() > MAX_TYPESCRIPT_COMPILER_LOCAL_KEY_BYTES {
        return Err(TypeScriptCompilerLocalKeyError);
    }
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptCompilerLocalKeyError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_compiler_local_key/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE.to_owned(),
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

/// Decodes and reconstructs the complete canonical local-key envelope identity.
///
/// # Errors
/// Rejects unknown fields, unsupported versions, invalid witnesses or noncanonical
/// mutation. Compiler/checker authority remains an independent consumer check.
pub fn decode_typescript_compiler_local_key_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptCompilerLocalKey, TypeScriptCompilerLocalKeyError> {
    if envelope.namespace != TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE
        || envelope.version != "1"
        || envelope.payload.len() > MAX_TYPESCRIPT_COMPILER_LOCAL_KEY_BYTES
    {
        return Err(TypeScriptCompilerLocalKeyError);
    }
    let proof =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptCompilerLocalKeyError)?;
    let expected = new_typescript_compiler_local_key_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptCompilerLocalKeyError)?,
        &proof,
        &envelope.evidence.derivation,
    )?;
    if expected != *envelope {
        return Err(TypeScriptCompilerLocalKeyError);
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
        let library = crate::decode_typescript_compiler_library_key_envelope(
            &crate::typescript_compiler_library_key::tests::fixture(),
        )
        .unwrap();
        let provenance = FactId::from_bytes([3; 20]);
        new_typescript_compiler_local_key_envelope(
            repository,
            generation,
            provenance,
            source(4, 60, 72),
            &TypeScriptCompilerLocalKey {
                field: SymbolId::from_bytes([5; 20]),
                target: SymbolId::from_bytes([6; 20]),
                bracketed_name: source(4, 60, 65).span(),
                key_use: source(4, 61, 64).span(),
                name: "key".to_owned(),
                declaration: source(4, 10, 30),
                declaration_name: source(4, 10, 13),
                initializer: source(4, 16, 30),
                callee: source(4, 16, 22),
                receiver_declaration: library.receiver_declaration,
                receiver_name: library.receiver_name,
                receiver_type: library.receiver_type,
                inventory: library.inventory,
                context: library.context,
                bundle: library.bundle,
                profiles: library.profiles,
            },
            &[
                FactRef::Fact(provenance),
                FactRef::Fact(FactId::from_bytes([8; 20])),
            ],
        )
        .unwrap()
    }

    #[test]
    fn compiler_local_key_codec_authenticates_sources_parents_and_canonical_payload() {
        let original = fixture();
        let proof = decode_typescript_compiler_local_key_envelope(&original).unwrap();
        assert_ne!(proof.field, proof.target);
        assert_eq!(original.evidence.derivation.len(), 6);
        let mut parents = original.evidence.derivation.clone();
        parents.reverse();
        parents.push(parents[0]);
        assert_eq!(
            new_typescript_compiler_local_key_envelope(
                original.repository,
                original.generation,
                original.provenance,
                original.evidence.source.clone().unwrap(),
                &proof,
                &parents
            )
            .unwrap(),
            original
        );
        for mutate in [
            |e: &mut ExtensionEnvelope| e.version = "2".into(),
            |e: &mut ExtensionEnvelope| e.payload.push(' '),
            |e: &mut ExtensionEnvelope| e.id = FactId::from_bytes([99; 20]),
            |e: &mut ExtensionEnvelope| e.provenance = FactId::from_bytes([99; 20]),
            |e: &mut ExtensionEnvelope| e.evidence.source = None,
            |e: &mut ExtensionEnvelope| e.criticality = ExtensionCriticality::Critical,
            |e: &mut ExtensionEnvelope| {
                e.evidence
                    .derivation
                    .retain(|p| *p != FactRef::Fact(e.provenance))
            },
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_compiler_local_key_envelope(&changed).is_err());
        }
        let mut changed = original;
        let mut json: serde_json::Value = serde_json::from_str(&changed.payload).unwrap();
        json["verified"] = true.into();
        changed.payload = serde_json::to_string(&json).unwrap();
        assert!(decode_typescript_compiler_local_key_envelope(&changed).is_err());
    }

    #[test]
    fn compiler_local_key_codec_refuses_bad_witnesses_and_preserves_forward_closure_bindings() {
        let original = fixture();
        let proof = decode_typescript_compiler_local_key_envelope(&original).unwrap();
        for mutate in [
            |p: &mut TypeScriptCompilerLocalKey| p.target = p.field,
            |p: &mut TypeScriptCompilerLocalKey| p.key_use = p.bracketed_name,
            |p: &mut TypeScriptCompilerLocalKey| p.declaration_name = p.declaration.clone(),
            |p: &mut TypeScriptCompilerLocalKey| p.initializer = p.declaration_name.clone(),
            |p: &mut TypeScriptCompilerLocalKey| p.callee = p.initializer.clone(),
            |p: &mut TypeScriptCompilerLocalKey| {
                p.callee = SourceRef::new(
                    p.callee.repository(),
                    p.callee.generation(),
                    p.callee.span(),
                    content_hash(b"stale"),
                    None,
                )
            },
            |p: &mut TypeScriptCompilerLocalKey| {
                p.declaration = SourceRef::new(
                    p.declaration.repository(),
                    GenerationId::from_bytes([99; 20]),
                    p.declaration.span(),
                    p.declaration.content_hash(),
                    None,
                )
            },
            |p: &mut TypeScriptCompilerLocalKey| {
                p.callee = SourceRef::new(
                    p.callee.repository(),
                    p.callee.generation(),
                    SourceSpan::new(FileId::from_bytes([99; 20]), 16, 22).unwrap(),
                    p.callee.content_hash(),
                    None,
                )
            },
            |p: &mut TypeScriptCompilerLocalKey| {
                p.receiver_type.content_hash = content_hash(b"stale")
            },
            |p: &mut TypeScriptCompilerLocalKey| p.receiver_type.end = 1024 * 1024 + 1,
            |p: &mut TypeScriptCompilerLocalKey| {
                p.receiver_declaration.path = "/__rootlight_tool__/lib/../escape.d.ts".into()
            },
            |p: &mut TypeScriptCompilerLocalKey| p.profiles.push(p.profiles[0].clone()),
            |p: &mut TypeScriptCompilerLocalKey| p.name = "key\n".into(),
        ] {
            let mut changed = proof.clone();
            mutate(&mut changed);
            assert!(
                new_typescript_compiler_local_key_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    original.evidence.source.clone().unwrap(),
                    &changed,
                    &original.evidence.derivation
                )
                .is_err()
            );
        }
        let mut forward = proof.clone();
        for witness in [
            &mut forward.declaration,
            &mut forward.declaration_name,
            &mut forward.initializer,
            &mut forward.callee,
        ] {
            *witness = SourceRef::new(
                witness.repository(),
                witness.generation(),
                SourceSpan::new(
                    witness.span().file(),
                    witness.span().start_byte() + 100,
                    witness.span().end_byte() + 100,
                )
                .unwrap(),
                witness.content_hash(),
                None,
            );
        }
        assert!(
            new_typescript_compiler_local_key_envelope(
                original.repository,
                original.generation,
                original.provenance,
                original.evidence.source.clone().unwrap(),
                &forward,
                &original.evidence.derivation
            )
            .is_ok()
        );
        assert!(
            new_typescript_compiler_local_key_envelope(
                original.repository,
                original.generation,
                original.provenance,
                original.evidence.source.clone().unwrap(),
                &proof,
                &[FactRef::Fact(original.provenance); 513]
            )
            .is_err()
        );
        let mut oversized = proof;
        oversized.profiles = (0..16)
            .map(|i| TypeScriptCompilerLibraryKeyProfile {
                id: format!("profile{i}"),
                configuration_sources: (0..128)
                    .map(|i| {
                        SourceRef::new(
                            original.repository,
                            original.generation,
                            SourceSpan::new(FileId::from_bytes([i; 20]), 0, 30).unwrap(),
                            content_hash(&[i]),
                            None,
                        )
                    })
                    .collect(),
                effective_options: content_hash(b"options"),
            })
            .collect();
        assert!(
            new_typescript_compiler_local_key_envelope(
                original.repository,
                original.generation,
                original.provenance,
                original.evidence.source.unwrap(),
                &oversized,
                &original.evidence.derivation
            )
            .is_err()
        );
    }
}
