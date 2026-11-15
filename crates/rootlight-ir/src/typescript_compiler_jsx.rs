//! Compiler-selected JSX name bindings preserve native markup identity.
//! Canonical certificates retain exact source and capture parents; consumers
//! separately establish compiler trust and emit no runtime JSX calls.

use rootlight_ids::{ContentHash, FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};

/// Namespace for a selected-program JSX name-binding certificate.
pub const TYPESCRIPT_COMPILER_JSX_NAMESPACE: &str = "rootlight.typescript_compiler_jsx";
/// Maximum serialized payload for one JSX certificate.
pub const MAX_TYPESCRIPT_COMPILER_JSX_BYTES: usize = 16 * 1024;

/// Checker-selected source declaration category, without runtime dispatch meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptCompilerJsxKind {
    /// A local component's actual native Variable.
    Component,
    /// An intrinsic name's actual native Field.
    Intrinsic,
}

/// One selected program's current configuration and effective options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerJsxProfile {
    /// Explicit selected-program identifier.
    pub id: String,
    /// Whole physical configurations consumed by this program.
    pub configuration_sources: Vec<SourceRef>,
    /// Canonical effective-options digest supplied by the compiler projector.
    pub effective_options: ContentHash,
}

/// Exact source witnesses for one existing markup element's selected name binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerJsx {
    /// Existing source-owned MarkupElement; its identity is unchanged.
    pub element: SymbolId,
    /// Exact opening tag NAME shared with the element's own Definition.
    pub tag: SourceSpan,
    /// Authored simple tag name.
    pub name: String,
    /// Exact category of the checker-selected target.
    pub kind: TypeScriptCompilerJsxKind,
    /// Existing native Variable or Field.
    pub target: SymbolId,
    /// Complete physical target declaration.
    pub declaration: SourceRef,
    /// Target declaration's actual own NAME Definition.
    pub declaration_name: SourceRef,
    /// Current generation-neutral inventory of every indexed file.
    pub inventory: ContentHash,
    /// Exact configured capture/provider context.
    pub context: ContentHash,
    /// Exact authenticated compiler/interpreter/driver bundle.
    pub bundle: ContentHash,
    /// Every applicable selected program agreeing on this binding.
    pub profiles: Vec<TypeScriptCompilerJsxProfile>,
}

/// Invalid, noncanonical, foreign or oversized JSX certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript compiler jsx evidence")]
pub struct TypeScriptCompilerJsxError;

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

/// Encodes a JSX certificate under the native element's complete FULL source.
///
/// The caller supplies compiler provenance and complete request/response packet
/// parents. Both entities and physical files are added as canonical parents.
/// Construction grants no compiler trust, profile agreement or runtime authority.
///
/// # Errors
/// Rejects foreign, malformed, duplicate-profile or over-budget witnesses.
pub fn new_typescript_compiler_jsx_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    proof: &TypeScriptCompilerJsx,
    parents: &[FactRef],
) -> Result<ExtensionEnvelope, TypeScriptCompilerJsxError> {
    if !owned(&source, repository, generation)
        || !contains(source.span(), proof.tag)
        || source.span() == proof.tag
        || proof.element == proof.target
        || proof.name.is_empty()
        || proof.name.len() > 256
        || proof.name.chars().any(char::is_control)
        || !owned(&proof.declaration, repository, generation)
        || !owned(&proof.declaration_name, repository, generation)
        || proof.declaration.content_hash() != proof.declaration_name.content_hash()
        || !contains(proof.declaration.span(), proof.declaration_name.span())
        || proof.declaration.span() == proof.declaration_name.span()
        || proof.profiles.is_empty()
        || proof.profiles.len() > 16
        || parents.len() > 512
        || !parents.contains(&FactRef::Fact(provenance))
    {
        return Err(TypeScriptCompilerJsxError);
    }
    let mut proof = proof.clone();
    proof.profiles.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    if proof
        .profiles
        .windows(2)
        .any(|pair| pair[0].id == pair[1].id)
    {
        return Err(TypeScriptCompilerJsxError);
    }
    for profile in &mut proof.profiles {
        if profile.id.is_empty()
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
        {
            return Err(TypeScriptCompilerJsxError);
        }
        profile.configuration_sources.sort_unstable();
        profile.configuration_sources.dedup();
    }
    let payload = serde_json::to_string(&proof).map_err(|_| TypeScriptCompilerJsxError)?;
    if payload.len() > MAX_TYPESCRIPT_COMPILER_JSX_BYTES {
        return Err(TypeScriptCompilerJsxError);
    }
    let mut derivation = parents.to_vec();
    derivation.extend([
        FactRef::Entity(proof.element),
        FactRef::Entity(proof.target),
        FactRef::File(source.span().file()),
        FactRef::File(proof.declaration.span().file()),
    ]);
    derivation.sort_unstable();
    derivation.dedup();
    if derivation.len() > 512 {
        return Err(TypeScriptCompilerJsxError);
    }
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_COMPILER_JSX_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptCompilerJsxError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_compiler_jsx/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_COMPILER_JSX_NAMESPACE.to_owned(),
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

/// Decodes and rebuilds the complete canonical JSX certificate identity.
///
/// # Errors
/// Rejects unknown fields, mutated ownership/parents, unsupported versions or bounds.
pub fn decode_typescript_compiler_jsx_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptCompilerJsx, TypeScriptCompilerJsxError> {
    if envelope.namespace != TYPESCRIPT_COMPILER_JSX_NAMESPACE
        || envelope.version != "1"
        || envelope.payload.len() > MAX_TYPESCRIPT_COMPILER_JSX_BYTES
    {
        return Err(TypeScriptCompilerJsxError);
    }
    let proof = serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptCompilerJsxError)?;
    let expected = new_typescript_compiler_jsx_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptCompilerJsxError)?,
        &proof,
        &envelope.evidence.derivation,
    )?;
    if expected != *envelope {
        return Err(TypeScriptCompilerJsxError);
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
        let provenance = FactId::from_bytes([3; 20]);
        new_typescript_compiler_jsx_envelope(
            repository,
            generation,
            provenance,
            source(4, 20, 40),
            &TypeScriptCompilerJsx {
                element: SymbolId::from_bytes([5; 20]),
                tag: source(4, 21, 25).span(),
                name: "Card".to_owned(),
                kind: TypeScriptCompilerJsxKind::Component,
                target: SymbolId::from_bytes([6; 20]),
                declaration: source(4, 0, 18),
                declaration_name: source(4, 6, 10),
                inventory: content_hash(b"inventory"),
                context: content_hash(b"context"),
                bundle: content_hash(b"bundle"),
                profiles: vec![TypeScriptCompilerJsxProfile {
                    id: "root".to_owned(),
                    configuration_sources: vec![source(7, 0, 30)],
                    effective_options: content_hash(b"preserve/noEmit"),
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
    fn compiler_jsx_codec_retains_native_sources_and_rejects_mutation() {
        let envelope = fixture();
        let proof = decode_typescript_compiler_jsx_envelope(&envelope).unwrap();
        assert_eq!(proof.name, "Card");
        for mutate in [
            |e: &mut ExtensionEnvelope| e.version = "2".to_owned(),
            |e: &mut ExtensionEnvelope| e.payload.push(' '),
            |e: &mut ExtensionEnvelope| {
                e.evidence.derivation.pop().unwrap();
            },
            |e: &mut ExtensionEnvelope| e.id = FactId::from_bytes([99; 20]),
        ] {
            let mut changed = envelope.clone();
            mutate(&mut changed);
            assert!(decode_typescript_compiler_jsx_envelope(&changed).is_err());
        }
        let mut changed = proof.clone();
        changed.tag = envelope.evidence.source.as_ref().unwrap().span();
        assert!(
            new_typescript_compiler_jsx_envelope(
                envelope.repository,
                envelope.generation,
                envelope.provenance,
                envelope.evidence.source.clone().unwrap(),
                &changed,
                &envelope.evidence.derivation
            )
            .is_err()
        );
        changed = proof;
        changed.profiles.push(changed.profiles[0].clone());
        assert!(
            new_typescript_compiler_jsx_envelope(
                envelope.repository,
                envelope.generation,
                envelope.provenance,
                envelope.evidence.source.unwrap(),
                &changed,
                &envelope.evidence.derivation
            )
            .is_err()
        );
    }
}
