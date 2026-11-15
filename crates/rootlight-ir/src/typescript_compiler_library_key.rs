//! Compiler-selected library declarations identify source-owned computed keys.
//! Library witnesses use authenticated tool paths and UTF-8 offsets, never
//! fabricated repository entities; consumers separately authenticate captures.

use rootlight_ids::{ContentHash, FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};

/// Namespace for a selected-program compiler-library computed-key certificate.
pub const TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE: &str =
    "rootlight.typescript_compiler_library_key";
/// Maximum serialized payload for one library-key certificate.
pub const MAX_TYPESCRIPT_COMPILER_LIBRARY_KEY_BYTES: usize = 16 * 1024;

/// Exact UTF-8 source witness in an authenticated compiler declaration library.
///
/// The path is a canonical direct member of `/__rootlight_tool__/lib/*.d.ts`.
/// The hash identifies the complete library bytes; this span is not a repository
/// `SourceRef` and conveys neither a repository symbol nor runtime execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerLibrarySpan {
    /// Canonical virtual compiler-library path.
    pub path: String,
    /// Complete authenticated library content hash.
    pub content_hash: ContentHash,
    /// Inclusive UTF-8 byte offset into the library.
    pub start: u64,
    /// Exclusive UTF-8 byte offset into the library.
    pub end: u64,
}

/// One applicable selected program's current configuration and effective options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerLibraryKeyProfile {
    /// Explicit selected-program identifier.
    pub id: String,
    /// Whole physical configuration files consumed by the program.
    pub configuration_sources: Vec<SourceRef>,
    /// Canonical effective-options digest supplied by the compiler projector.
    pub effective_options: ContentHash,
}

/// Checker-selected immutable library member for an existing computed Field.
///
/// All applicable programs must agree on the receiver and member declarations.
/// This certificate preserves source Field identity and does not create an
/// external Variable, a `RefersTo` edge, or a runtime value claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerLibraryKey {
    /// Existing source-owned computed Field.
    pub field: SymbolId,
    /// Complete physical bracketed NAME, including its brackets.
    pub bracketed_name: SourceSpan,
    /// Actual receiver identifier inside the bracketed NAME.
    pub receiver: SourceSpan,
    /// Actual member identifier after the receiver.
    pub member: SourceSpan,
    /// Authored member spelling, independently checked by consumers.
    pub name: String,
    /// Complete library variable declaration selected for the receiver.
    pub receiver_declaration: TypeScriptCompilerLibrarySpan,
    /// Actual receiver NAME inside its library declaration.
    pub receiver_name: TypeScriptCompilerLibrarySpan,
    /// Receiver's explicit library type annotation.
    pub receiver_type: TypeScriptCompilerLibrarySpan,
    /// Complete selected library member declaration.
    pub declaration: TypeScriptCompilerLibrarySpan,
    /// Actual member NAME inside its declaration.
    pub declaration_name: TypeScriptCompilerLibrarySpan,
    /// Explicit unique-symbol annotation in the member declaration.
    pub unique_symbol_annotation: TypeScriptCompilerLibrarySpan,
    /// Current generation-neutral inventory of every indexed file.
    pub inventory: ContentHash,
    /// Exact configured capture/provider context.
    pub context: ContentHash,
    /// Exact authenticated compiler/interpreter/driver bundle.
    pub bundle: ContentHash,
    /// Every applicable selected program agreeing on the library identity.
    pub profiles: Vec<TypeScriptCompilerLibraryKeyProfile>,
}

/// Invalid, noncanonical, foreign or over-budget library-key certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript compiler library key evidence")]
pub struct TypeScriptCompilerLibraryKeyError;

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

/// Encodes a library-key certificate under the existing Field's FULL source.
///
/// Supply complete compiler request/response packet parents and provenance.
/// Construction canonicalizes profiles, configuration sources and parents, adding
/// the current Field and physical files. It authenticates no compiler by itself.
/// Library witnesses must be nonempty, end within the 1 MiB library-input limit,
/// and properly nest in consistent snapshots; receiver/member spans stay in brackets.
///
/// # Errors
/// Rejects foreign sources, invalid paths/spans, duplicate profiles, missing
/// provenance parents, unsupported witness geometry or exceeded payload limits.
pub fn new_typescript_compiler_library_key_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    proof: &TypeScriptCompilerLibraryKey,
    parents: &[FactRef],
) -> Result<ExtensionEnvelope, TypeScriptCompilerLibraryKeyError> {
    let bracket = proof.bracketed_name;
    let library = [
        &proof.receiver_declaration,
        &proof.receiver_name,
        &proof.receiver_type,
        &proof.declaration,
        &proof.declaration_name,
        &proof.unique_symbol_annotation,
    ];
    if !owned(&source, repository, generation)
        || !contains(source.span(), bracket)
        || source.span() == bracket
        || !contains(bracket, proof.receiver)
        || !contains(bracket, proof.member)
        || proof.receiver.start_byte() <= bracket.start_byte()
        || proof.member.end_byte() >= bracket.end_byte()
        || proof.receiver.end_byte() >= proof.member.start_byte()
        || proof.name.is_empty()
        || proof.name.len() > 256
        || proof.name.chars().any(char::is_control)
        || library.iter().any(|span| !valid_library_span(span))
        || !nested_library(&proof.receiver_declaration, &proof.receiver_name)
        || !nested_library(&proof.receiver_declaration, &proof.receiver_type)
        || proof.receiver_name.end >= proof.receiver_type.start
        || !nested_library(&proof.declaration, &proof.declaration_name)
        || !nested_library(&proof.declaration, &proof.unique_symbol_annotation)
        || proof.declaration_name.end >= proof.unique_symbol_annotation.start
        || library.iter().any(|a| {
            library
                .iter()
                .any(|b| a.path == b.path && a.content_hash != b.content_hash)
        })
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
                || profile
                    .configuration_sources
                    .iter()
                    .any(|s| !owned(s, repository, generation) || s.span().start_byte() != 0)
        })
    {
        return Err(TypeScriptCompilerLibraryKeyError);
    }
    let mut proof = proof.clone();
    proof.profiles.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    if proof
        .profiles
        .windows(2)
        .any(|pair| pair[0].id == pair[1].id)
    {
        return Err(TypeScriptCompilerLibraryKeyError);
    }
    let mut derivation = parents.to_vec();
    derivation.extend([
        FactRef::Entity(proof.field),
        FactRef::File(source.span().file()),
    ]);
    for profile in &mut proof.profiles {
        profile.configuration_sources.sort_unstable();
        profile.configuration_sources.dedup();
        derivation.extend(
            profile
                .configuration_sources
                .iter()
                .map(|s| FactRef::File(s.span().file())),
        );
    }
    derivation.sort_unstable();
    derivation.dedup();
    if derivation.len() > 512 {
        return Err(TypeScriptCompilerLibraryKeyError);
    }
    let payload = serde_json::to_string(&proof).map_err(|_| TypeScriptCompilerLibraryKeyError)?;
    if payload.len() > MAX_TYPESCRIPT_COMPILER_LIBRARY_KEY_BYTES {
        return Err(TypeScriptCompilerLibraryKeyError);
    }
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptCompilerLibraryKeyError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_compiler_library_key/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE.to_owned(),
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

/// Decodes and rebuilds every canonical source, library, payload and parent field.
///
/// # Errors
/// Rejects unknown fields, unsupported versions, malformed witnesses or any
/// noncanonical mutation. Compiler trust and library contents remain consumer checks.
pub fn decode_typescript_compiler_library_key_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptCompilerLibraryKey, TypeScriptCompilerLibraryKeyError> {
    if envelope.namespace != TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE
        || envelope.version != "1"
        || envelope.payload.len() > MAX_TYPESCRIPT_COMPILER_LIBRARY_KEY_BYTES
    {
        return Err(TypeScriptCompilerLibraryKeyError);
    }
    let proof =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptCompilerLibraryKeyError)?;
    let expected = new_typescript_compiler_library_key_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptCompilerLibraryKeyError)?,
        &proof,
        &envelope.evidence.derivation,
    )?;
    if expected != *envelope {
        return Err(TypeScriptCompilerLibraryKeyError);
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
        let library = |path: &str, start, end| TypeScriptCompilerLibrarySpan {
            path: format!("/__rootlight_tool__/lib/{path}"),
            content_hash: content_hash(path.as_bytes()),
            start,
            end,
        };
        let provenance = FactId::from_bytes([3; 20]);
        new_typescript_compiler_library_key_envelope(
            repository,
            generation,
            provenance,
            source(4, 20, 50),
            &TypeScriptCompilerLibraryKey {
                field: SymbolId::from_bytes([5; 20]),
                bracketed_name: source(4, 20, 37).span(),
                receiver: source(4, 21, 27).span(),
                member: source(4, 28, 36).span(),
                name: "iterator".to_owned(),
                receiver_declaration: library("lib.es2015.symbol.d.ts", 10, 45),
                receiver_name: library("lib.es2015.symbol.d.ts", 10, 16),
                receiver_type: library("lib.es2015.symbol.d.ts", 18, 45),
                declaration: library("lib.es2015.symbol.wellknown.d.ts", 100, 133),
                declaration_name: library("lib.es2015.symbol.wellknown.d.ts", 109, 117),
                unique_symbol_annotation: library("lib.es2015.symbol.wellknown.d.ts", 119, 132),
                inventory: content_hash(b"inventory"),
                context: content_hash(b"context"),
                bundle: content_hash(b"bundle"),
                profiles: vec![TypeScriptCompilerLibraryKeyProfile {
                    id: "root".to_owned(),
                    configuration_sources: vec![source(7, 0, 30)],
                    effective_options: content_hash(b"options"),
                }],
            },
            &[
                FactRef::Fact(provenance),
                FactRef::Fact(FactId::from_bytes([8; 20])),
            ],
        )
        .unwrap()
    }

    #[test]
    fn library_key_codec_preserves_external_witnesses_and_canonical_parents() {
        let original = fixture();
        let proof = decode_typescript_compiler_library_key_envelope(&original).unwrap();
        assert_eq!(proof.name, "iterator");
        assert_ne!(proof.receiver_declaration.path, proof.declaration.path);
        assert_eq!(original.evidence.derivation.len(), 5);
        let mut parents = original.evidence.derivation.clone();
        parents.reverse();
        parents.push(parents[0]);
        assert_eq!(
            new_typescript_compiler_library_key_envelope(
                original.repository,
                original.generation,
                original.provenance,
                original.evidence.source.clone().unwrap(),
                &proof,
                &parents,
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
                    .retain(|p| *p != FactRef::Fact(e.provenance));
            },
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_compiler_library_key_envelope(&changed).is_err());
        }
        let mut changed = original;
        let mut json: serde_json::Value = serde_json::from_str(&changed.payload).unwrap();
        json["verified"] = true.into();
        changed.payload = serde_json::to_string(&json).unwrap();
        assert!(decode_typescript_compiler_library_key_envelope(&changed).is_err());
    }

    #[test]
    fn library_key_codec_refuses_geometry_snapshot_path_and_quota_substitution() {
        let original = fixture();
        let proof = decode_typescript_compiler_library_key_envelope(&original).unwrap();
        for mutate in [
            |p: &mut TypeScriptCompilerLibraryKey| p.receiver = p.bracketed_name,
            |p: &mut TypeScriptCompilerLibraryKey| p.member = p.receiver,
            |p: &mut TypeScriptCompilerLibraryKey| p.receiver_name = p.receiver_declaration.clone(),
            |p: &mut TypeScriptCompilerLibraryKey| p.receiver_type.start = p.receiver_name.end,
            |p: &mut TypeScriptCompilerLibraryKey| {
                p.declaration_name = p.unique_symbol_annotation.clone()
            },
            |p: &mut TypeScriptCompilerLibraryKey| {
                p.declaration_name.content_hash = content_hash(b"stale")
            },
            |p: &mut TypeScriptCompilerLibraryKey| {
                p.declaration.path = "/__rootlight_tool__/lib/../escape.d.ts".into()
            },
            |p: &mut TypeScriptCompilerLibraryKey| {
                p.declaration.path = "/__rootlight_project__/lib.d.ts".into()
            },
            |p: &mut TypeScriptCompilerLibraryKey| p.declaration.end = u64::MAX,
            |p: &mut TypeScriptCompilerLibraryKey| {
                p.declaration.start = 1024 * 1024;
                p.declaration.end = 1024 * 1024 + 1;
            },
            |p: &mut TypeScriptCompilerLibraryKey| p.profiles.push(p.profiles[0].clone()),
            |p: &mut TypeScriptCompilerLibraryKey| p.name = "iterator\n".into(),
            |p: &mut TypeScriptCompilerLibraryKey| {
                let s = &p.profiles[0].configuration_sources[0];
                p.profiles[0].configuration_sources[0] = SourceRef::new(
                    s.repository(),
                    GenerationId::from_bytes([99; 20]),
                    s.span(),
                    s.content_hash(),
                    None,
                );
            },
        ] {
            let mut changed = proof.clone();
            mutate(&mut changed);
            assert!(
                new_typescript_compiler_library_key_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    original.evidence.source.clone().unwrap(),
                    &changed,
                    &original.evidence.derivation,
                )
                .is_err()
            );
        }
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
            new_typescript_compiler_library_key_envelope(
                original.repository,
                original.generation,
                original.provenance,
                original.evidence.source.clone().unwrap(),
                &oversized,
                &original.evidence.derivation,
            )
            .is_err()
        );
        assert!(
            new_typescript_compiler_library_key_envelope(
                original.repository,
                original.generation,
                original.provenance,
                original.evidence.source.unwrap(),
                &oversized,
                &[FactRef::Fact(original.provenance); 513],
            )
            .is_err()
        );
    }
}
