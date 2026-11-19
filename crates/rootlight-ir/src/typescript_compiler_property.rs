//! Same-Program property declarations certify an existing native member Reference.
//! A Field is a source slot, not a runtime callable; canonical parents preserve
//! both compiler custody and the native producer needed for exact retraction.

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};
use rootlight_ids::{ContentHash, FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

/// Namespace for an exact selected-Program property-declaration certificate.
pub const TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE: &str = "rootlight.typescript_compiler_property";
/// Maximum serialized payload for one property certificate.
pub const MAX_TYPESCRIPT_COMPILER_PROPERTY_BYTES: usize = 16 * 1024;

/// Closed checker declaration category without runtime-value authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptCompilerPropertyKind {
    /// An explicit project property signature represented by a native Field.
    PropertySignature,
    /// A native class Field declared by an authored constructor parameter.
    ParameterProperty,
}

/// One applicable Program's current configuration and effective options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerPropertyProfile {
    /// Explicit selected Program identifier.
    pub id: String,
    /// Whole physical configurations consumed while selecting this Program.
    pub configuration_sources: Vec<SourceRef>,
    /// Canonical effective compiler-options digest.
    pub effective_options: ContentHash,
}

/// Exact current source witnesses for one existing member Reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerProperty {
    /// Native receiver expression inside the full property access.
    pub receiver: SourceSpan,
    /// Existing member Reference NAME at the end of the access.
    pub member: SourceSpan,
    /// Canonical authored property identifier.
    pub name: String,
    /// Native producer retained for reversible Reference ownership.
    pub native_provenance: FactId,
    /// Exact supported declaration category.
    pub kind: TypeScriptCompilerPropertyKind,
    /// Existing native Field selected by every applicable Program.
    pub target: SymbolId,
    /// Whole property signature without its separator, or whole parameter with its modifiers.
    pub declaration: SourceRef,
    /// Actual Field NAME Definition.
    pub declaration_name: SourceRef,
    /// Current generation-neutral indexed source inventory.
    pub inventory: ContentHash,
    /// Exact configured compiler provider context.
    pub context: ContentHash,
    /// Authenticated interpreter, compiler and fixed-driver bundle.
    pub bundle: ContentHash,
    /// Complete applicable Program agreement, never a union of foreign targets.
    pub profiles: Vec<TypeScriptCompilerPropertyProfile>,
}

/// Invalid, foreign, noncanonical or oversized property evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript compiler property evidence")]
pub struct TypeScriptCompilerPropertyError;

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

/// Encodes a property proof under its complete physical access source.
///
/// Parents retain complete authenticated capture packets and native provenance.
/// Construction establishes geometry and canonical identity, not compiler trust.
///
/// # Errors
/// Rejects foreign sources, invalid ranges, ambiguous profiles or exceeded bounds.
pub fn new_typescript_compiler_property_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    proof: &TypeScriptCompilerProperty,
    parents: &[FactRef],
) -> Result<ExtensionEnvelope, TypeScriptCompilerPropertyError> {
    let full = source.span();
    if !owned(&source, repository, generation)
        || !contains(full, proof.receiver)
        || !contains(full, proof.member)
        || proof.receiver.start_byte() != full.start_byte()
        || proof.member.end_byte() != full.end_byte()
        || proof.receiver.end_byte() >= proof.member.start_byte()
        || proof.native_provenance == provenance
        || proof.name.is_empty()
        || proof.name.len() > 256
        || proof.name.chars().any(char::is_control)
        || !owned(&proof.declaration, repository, generation)
        || !owned(&proof.declaration_name, repository, generation)
        || proof.declaration.content_hash() != proof.declaration_name.content_hash()
        || !contains(proof.declaration.span(), proof.declaration_name.span())
        || proof.declaration.span() == proof.declaration_name.span()
        || (proof.kind == TypeScriptCompilerPropertyKind::ParameterProperty
            && proof.declaration.span().start_byte() >= proof.declaration_name.span().start_byte())
        || proof.profiles.is_empty()
        || proof.profiles.len() > 16
        || parents.len() > 512
        || !parents.contains(&FactRef::Fact(provenance))
        || !parents.contains(&FactRef::Fact(proof.native_provenance))
    {
        return Err(TypeScriptCompilerPropertyError);
    }
    let mut proof = proof.clone();
    proof.profiles.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    if proof
        .profiles
        .windows(2)
        .any(|pair| pair[0].id == pair[1].id)
    {
        return Err(TypeScriptCompilerPropertyError);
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
            return Err(TypeScriptCompilerPropertyError);
        }
        profile.configuration_sources.sort_unstable();
        profile.configuration_sources.dedup();
    }
    let payload = serde_json::to_string(&proof).map_err(|_| TypeScriptCompilerPropertyError)?;
    if payload.len() > MAX_TYPESCRIPT_COMPILER_PROPERTY_BYTES {
        return Err(TypeScriptCompilerPropertyError);
    }
    let mut derivation = parents.to_vec();
    derivation.extend([
        FactRef::Entity(proof.target),
        FactRef::File(full.file()),
        FactRef::File(proof.declaration.span().file()),
    ]);
    derivation.sort_unstable();
    derivation.dedup();
    if derivation.len() > 512 {
        return Err(TypeScriptCompilerPropertyError);
    }
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptCompilerPropertyError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_compiler_property/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE.to_owned(),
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

/// Rebuilds the complete canonical property-proof identity and source parents.
///
/// # Errors
/// Rejects unsupported versions, changed parents, unknown fields or malformed proof geometry.
pub fn decode_typescript_compiler_property_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptCompilerProperty, TypeScriptCompilerPropertyError> {
    if envelope.namespace != TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE
        || envelope.version != "1"
        || envelope.payload.len() > MAX_TYPESCRIPT_COMPILER_PROPERTY_BYTES
    {
        return Err(TypeScriptCompilerPropertyError);
    }
    let proof =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptCompilerPropertyError)?;
    let expected = new_typescript_compiler_property_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptCompilerPropertyError)?,
        &proof,
        &envelope.evidence.derivation,
    )?;
    if expected != *envelope {
        return Err(TypeScriptCompilerPropertyError);
    }
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, content_hash};
    fn fixture(kind: TypeScriptCompilerPropertyKind) -> ExtensionEnvelope {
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
        let compiler = FactId::from_bytes([3; 20]);
        let native = FactId::from_bytes([4; 20]);
        let name_start = match kind {
            TypeScriptCompilerPropertyKind::PropertySignature => 0,
            TypeScriptCompilerPropertyKind::ParameterProperty => 7,
        };
        new_typescript_compiler_property_envelope(
            repository,
            generation,
            compiler,
            source(5, 10, 23),
            &TypeScriptCompilerProperty {
                receiver: source(5, 10, 17).span(),
                member: source(5, 18, 23).span(),
                name: "build".to_owned(),
                native_provenance: native,
                kind,
                target: SymbolId::from_bytes([6; 20]),
                declaration: source(7, 0, 35),
                declaration_name: source(7, name_start, name_start + 5),
                inventory: content_hash(b"inventory"),
                context: content_hash(b"context"),
                bundle: content_hash(b"bundle"),
                profiles: vec![TypeScriptCompilerPropertyProfile {
                    id: "selected".to_owned(),
                    configuration_sources: vec![source(8, 0, 40)],
                    effective_options: content_hash(b"noEmit"),
                }],
            },
            &[FactRef::Fact(compiler), FactRef::Fact(native)],
        )
        .unwrap()
    }
    #[test]
    fn property_codec_preserves_native_parent_and_rejects_mutation() {
        let envelope = fixture(TypeScriptCompilerPropertyKind::PropertySignature);
        let proof = decode_typescript_compiler_property_envelope(&envelope).unwrap();
        assert!(
            envelope
                .evidence
                .derivation
                .contains(&FactRef::Fact(proof.native_provenance))
        );
        for mutate in [
            |e: &mut ExtensionEnvelope| e.version = "2".to_owned(),
            |e: &mut ExtensionEnvelope| e.payload.push(' '),
            |e: &mut ExtensionEnvelope| e.id = FactId::from_bytes([99; 20]),
            |e: &mut ExtensionEnvelope| {
                e.evidence
                    .derivation
                    .retain(|p| *p != FactRef::Fact(FactId::from_bytes([4; 20])))
            },
        ] {
            let mut changed = envelope.clone();
            mutate(&mut changed);
            assert!(decode_typescript_compiler_property_envelope(&changed).is_err());
        }
    }
    #[test]
    fn parameter_property_codec_round_trips_and_requires_written_parameter_prefix() {
        let envelope = fixture(TypeScriptCompilerPropertyKind::ParameterProperty);
        let mut proof = decode_typescript_compiler_property_envelope(&envelope).unwrap();
        assert_eq!(
            proof.kind,
            TypeScriptCompilerPropertyKind::ParameterProperty
        );
        let signature = fixture(TypeScriptCompilerPropertyKind::PropertySignature);
        proof.declaration_name = decode_typescript_compiler_property_envelope(&signature)
            .unwrap()
            .declaration_name;
        assert!(
            new_typescript_compiler_property_envelope(
                envelope.repository,
                envelope.generation,
                envelope.provenance,
                envelope.evidence.source.unwrap(),
                &proof,
                &envelope.evidence.derivation
            )
            .is_err()
        );
    }
    #[test]
    fn property_codec_refuses_overlapping_receiver_and_duplicate_profile_authority() {
        let envelope = fixture(TypeScriptCompilerPropertyKind::PropertySignature);
        let mut proof = decode_typescript_compiler_property_envelope(&envelope).unwrap();
        proof.receiver = proof.member;
        assert!(
            new_typescript_compiler_property_envelope(
                envelope.repository,
                envelope.generation,
                envelope.provenance,
                envelope.evidence.source.clone().unwrap(),
                &proof,
                &envelope.evidence.derivation
            )
            .is_err()
        );
        let mut proof = decode_typescript_compiler_property_envelope(&envelope).unwrap();
        proof.profiles.push(proof.profiles[0].clone());
        assert!(
            new_typescript_compiler_property_envelope(
                envelope.repository,
                envelope.generation,
                envelope.provenance,
                envelope.evidence.source.clone().unwrap(),
                &proof,
                &envelope.evidence.derivation
            )
            .is_err()
        );
    }
}
