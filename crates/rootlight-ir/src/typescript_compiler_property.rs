//! Same-Program declarations certify an existing native member Reference.
//! The retained parents preserve compiler custody and reversible native ownership.

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};
use rootlight_ids::{ContentHash, FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

/// Namespace for an exact selected-Program property-declaration certificate.
pub const TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE: &str = "rootlight.typescript_compiler_property";
/// Namespace for the shared authenticated capture used by property certificates.
pub const TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE: &str =
    "rootlight.typescript_compiler_property_capture";
/// Maximum serialized payload for one property certificate.
pub const MAX_TYPESCRIPT_COMPILER_PROPERTY_BYTES: usize = 16 * 1024;
/// Maximum number of written declarations in one complete member set.
pub const MAX_TYPESCRIPT_MEMBER_DECLARATIONS: usize = 16;

/// Closed checker declaration category without runtime-value authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptCompilerPropertyKind {
    /// An explicit project property signature represented by a native Field.
    PropertySignature,
    /// A native class Field declared by an authored constructor parameter.
    ParameterProperty,
    /// A native instance Field explicitly declared in the Class selected by direct `this`.
    PropertyDeclaration,
    /// A native instance Class Field selected through a plain Identifier receiver.
    InstancePropertyDeclaration,
    /// An exact written field or method selected for declaration navigation.
    MemberDeclaration,
    /// An exact computed signature selected through its checker-proven string key.
    ComputedMemberDeclaration,
    /// An exact declaration introduced by a written assignment on a callable binding.
    CallableAssignmentDeclaration,
    /// A declaration introduced by a first plain write on a fresh const object.
    ObjectAssignmentDeclaration,
}

impl TypeScriptCompilerPropertyKind {
    /// Whether the certificate provides declaration navigation without effect authority.
    #[must_use]
    pub const fn reference_only(self) -> bool {
        matches!(
            self,
            Self::MemberDeclaration
                | Self::ComputedMemberDeclaration
                | Self::CallableAssignmentDeclaration
                | Self::ObjectAssignmentDeclaration
        )
    }

    /// Whether a written assignment provides the property's declaration.
    #[must_use]
    pub const fn assignment_declaration(self) -> bool {
        matches!(
            self,
            Self::CallableAssignmentDeclaration | Self::ObjectAssignmentDeclaration
        )
    }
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
    /// Existing written declaration selected by every applicable Program.
    pub target: SymbolId,
    /// Whole property signature or field declaration without a separator, or whole parameter with modifiers.
    pub declaration: SourceRef,
    /// Exact native member NAME Definition.
    pub declaration_name: SourceRef,
    /// Exact native Definition of the callable binding that owns an assignment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_owner: Option<SourceRef>,
    /// Other members in the same complete declaration set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<TypeScriptCompilerPropertyDeclaration>,
    /// Current generation-neutral indexed source inventory.
    pub inventory: ContentHash,
    /// Exact configured compiler provider context.
    pub context: ContentHash,
    /// Authenticated interpreter, compiler and fixed-driver bundle.
    pub bundle: ContentHash,
    /// Complete applicable Program agreement, never a union of foreign targets.
    pub profiles: Vec<TypeScriptCompilerPropertyProfile>,
}

/// One native declaration and its source-backed Definition in a member set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerPropertyDeclaration {
    /// Native declaration entity.
    pub target: SymbolId,
    /// Exact declaration evidence.
    pub declaration: SourceRef,
    /// Exact written member name.
    pub declaration_name: SourceRef,
    /// Named export site through which the compiler selected this final binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_site: Option<SourceRef>,
}

impl TypeScriptCompilerProperty {
    /// The complete native declaration set, including the primary declaration.
    pub fn declarations(&self) -> impl Iterator<Item = (SymbolId, &SourceRef, &SourceRef)> {
        std::iter::once((self.target, &self.declaration, &self.declaration_name)).chain(
            self.alternatives
                .iter()
                .map(|other| (other.target, &other.declaration, &other.declaration_name)),
        )
    }
}

/// Invalid, foreign, noncanonical or oversized property evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript compiler property evidence")]
pub struct TypeScriptCompilerPropertyError;

/// Binds the exact compiler capture to a single reusable evidence parent.
///
/// # Errors
/// Rejects missing compiler provenance, non-fact parents or oversized capture evidence.
pub fn new_typescript_compiler_property_capture(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    parents: &[FactRef],
) -> Result<ExtensionEnvelope, TypeScriptCompilerPropertyError> {
    if parents.len() > 512
        || !parents.contains(&FactRef::Fact(provenance))
        || parents
            .iter()
            .any(|parent| !matches!(parent, FactRef::Fact(_)))
    {
        return Err(TypeScriptCompilerPropertyError);
    }
    let mut derivation = parents.to_vec();
    derivation.sort_unstable();
    derivation.dedup();
    if derivation.len() < 3 {
        return Err(TypeScriptCompilerPropertyError);
    }
    let namespace = TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE;
    let identity = serde_json::to_vec(&(
        namespace,
        "1",
        repository,
        generation,
        provenance,
        &derivation,
    ))
    .map_err(|_| TypeScriptCompilerPropertyError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact(
            "rootlight.typescript_compiler_property_capture/v1",
            &identity,
        )
        .id(),
        repository,
        generation,
        namespace: namespace.to_owned(),
        version: "1".to_owned(),
        criticality: ExtensionCriticality::Noncritical,
        payload: "{}".to_owned(),
        provenance,
        evidence: FactEvidence {
            source: None,
            derivation,
        },
    })
}

/// Verifies the canonical identity and evidence of a shared property capture.
///
/// # Errors
/// Rejects changes to the envelope or its parent identities.
pub fn verify_typescript_compiler_property_capture(
    envelope: &ExtensionEnvelope,
) -> Result<(), TypeScriptCompilerPropertyError> {
    let expected = new_typescript_compiler_property_capture(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        &envelope.evidence.derivation,
    )?;
    if *envelope != expected {
        return Err(TypeScriptCompilerPropertyError);
    }
    Ok(())
}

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
/// Parents retain authenticated capture evidence and native provenance.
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
        || (proof.declaration.span() == proof.declaration_name.span()
            && proof.kind != TypeScriptCompilerPropertyKind::MemberDeclaration)
        || (proof.kind == TypeScriptCompilerPropertyKind::ComputedMemberDeclaration
            && proof.declaration.span().start_byte() != proof.declaration_name.span().start_byte())
        || proof.kind.assignment_declaration() != proof.assignment_owner.is_some()
        || (proof.kind == TypeScriptCompilerPropertyKind::ObjectAssignmentDeclaration
            && proof.member != proof.declaration_name.span())
        || proof.assignment_owner.as_ref().is_some_and(|owner| {
            !owned(owner, repository, generation)
                || owner.span().file() != proof.declaration.span().file()
                || owner.content_hash() != proof.declaration.content_hash()
                || proof.declaration.span().start_byte() >= proof.declaration_name.span().start_byte()
                || proof.declaration_name.span().end_byte() >= proof.declaration.span().end_byte()
        })
        || proof.alternatives.len() >= MAX_TYPESCRIPT_MEMBER_DECLARATIONS
        || (!proof.alternatives.is_empty()
            && proof.kind != TypeScriptCompilerPropertyKind::MemberDeclaration)
        || (proof.kind == TypeScriptCompilerPropertyKind::ParameterProperty
            && proof.declaration.span().start_byte() >= proof.declaration_name.span().start_byte())
        // The wire checks `this` in decoded text. These spans count physical UTF-8 or UTF-16 bytes.
        || (proof.kind == TypeScriptCompilerPropertyKind::PropertyDeclaration
            && (proof.declaration.span().file() != full.file()
                || proof.declaration.content_hash() != source.content_hash()
                || !matches!(
                    proof.receiver.end_byte() - proof.receiver.start_byte(),
                    4 | 8
                )))
        || (proof.kind == TypeScriptCompilerPropertyKind::InstancePropertyDeclaration
            && proof.declaration.span().file() == full.file()
            && proof.declaration.content_hash() != source.content_hash())
        || proof.profiles.is_empty()
        || proof.profiles.len() > 16
        || parents.len() > 512
        || !parents.contains(&FactRef::Fact(provenance))
        || !parents.contains(&FactRef::Fact(proof.native_provenance))
    {
        return Err(TypeScriptCompilerPropertyError);
    }
    let mut proof = proof.clone();
    proof.alternatives.sort_unstable_by(|a, b| {
        a.export_site
            .is_some()
            .cmp(&b.export_site.is_some())
            .then_with(|| a.declaration_name.cmp(&b.declaration_name))
    });
    let mut targets = std::collections::BTreeSet::from([proof.target]);
    let mut previous = (false, &proof.declaration_name);
    for other in &proof.alternatives {
        let current = (other.export_site.is_some(), &other.declaration_name);
        if !owned(&other.declaration, repository, generation)
            || !owned(&other.declaration_name, repository, generation)
            || other.declaration.content_hash() != other.declaration_name.content_hash()
            || !contains(other.declaration.span(), other.declaration_name.span())
            || current <= previous
            || !targets.insert(other.target)
            || other.export_site.as_ref().is_some_and(|source| {
                previous.0
                    || !owned(source, repository, generation)
                    || source.span() == other.declaration_name.span()
            })
        {
            return Err(TypeScriptCompilerPropertyError);
        }
        previous = current;
    }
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
    derivation.push(FactRef::File(full.file()));
    for (target, declaration, _) in proof.declarations() {
        derivation.extend([
            FactRef::Entity(target),
            FactRef::File(declaration.span().file()),
        ]);
    }
    derivation.extend(
        proof
            .alternatives
            .iter()
            .filter_map(|row| row.export_site.as_ref())
            .map(|source| FactRef::File(source.span().file())),
    );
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
        let (declaration_file, name_start, receiver_end) = match kind {
            TypeScriptCompilerPropertyKind::PropertySignature => (7, 0, 17),
            TypeScriptCompilerPropertyKind::ParameterProperty => (7, 7, 17),
            TypeScriptCompilerPropertyKind::PropertyDeclaration => (5, 0, 14),
            TypeScriptCompilerPropertyKind::InstancePropertyDeclaration => (7, 0, 16),
            TypeScriptCompilerPropertyKind::MemberDeclaration => (7, 0, 17),
            TypeScriptCompilerPropertyKind::ComputedMemberDeclaration => (7, 0, 17),
            TypeScriptCompilerPropertyKind::CallableAssignmentDeclaration
            | TypeScriptCompilerPropertyKind::ObjectAssignmentDeclaration => (7, 0, 17),
        };
        let access_end = receiver_end + 1 + 5;
        new_typescript_compiler_property_envelope(
            repository,
            generation,
            compiler,
            source(5, 10, access_end),
            &TypeScriptCompilerProperty {
                assignment_owner: None,
                alternatives: Vec::new(),
                receiver: source(5, 10, receiver_end).span(),
                member: source(5, receiver_end + 1, access_end).span(),
                name: "build".to_owned(),
                native_provenance: native,
                kind,
                target: SymbolId::from_bytes([6; 20]),
                declaration: source(declaration_file, 0, 35),
                declaration_name: source(declaration_file, name_start, name_start + 5),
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
    fn property_declaration_codec_requires_one_current_source_and_physical_this_width() {
        let envelope = fixture(TypeScriptCompilerPropertyKind::PropertyDeclaration);
        let proof = decode_typescript_compiler_property_envelope(&envelope).unwrap();
        assert_eq!(
            proof.kind,
            TypeScriptCompilerPropertyKind::PropertyDeclaration
        );
        let source = envelope.evidence.source.unwrap();
        // Physical UTF-16 positions include the two-byte BOM.
        let utf16_span = |span: SourceSpan| {
            SourceSpan::new(
                span.file(),
                2 + span.start_byte() * 2,
                2 + span.end_byte() * 2,
            )
            .unwrap()
        };
        let utf16_ref = |reference: &SourceRef| {
            SourceRef::new(
                reference.repository(),
                reference.generation(),
                utf16_span(reference.span()),
                content_hash(b"utf16 source"),
                None,
            )
        };
        let mut utf16 = proof.clone();
        utf16.receiver = utf16_span(proof.receiver);
        utf16.member = utf16_span(proof.member);
        utf16.declaration = utf16_ref(&proof.declaration);
        utf16.declaration_name = utf16_ref(&proof.declaration_name);
        let utf16_envelope = new_typescript_compiler_property_envelope(
            envelope.repository,
            envelope.generation,
            envelope.provenance,
            utf16_ref(&source),
            &utf16,
            &envelope.evidence.derivation,
        )
        .unwrap();
        assert_eq!(
            decode_typescript_compiler_property_envelope(&utf16_envelope).unwrap(),
            utf16
        );

        let assert_invalid = |changed: &TypeScriptCompilerProperty| {
            assert!(
                new_typescript_compiler_property_envelope(
                    envelope.repository,
                    envelope.generation,
                    envelope.provenance,
                    source.clone(),
                    changed,
                    &envelope.evidence.derivation,
                )
                .is_err()
            );
        };

        let mut changed = proof.clone();
        changed.receiver = SourceSpan::new(proof.receiver.file(), 10, 13).unwrap();
        assert_invalid(&changed);

        for (file, hash) in [
            (FileId::from_bytes([42; 20]), source.content_hash()),
            (source.span().file(), content_hash(b"previous snapshot")),
        ] {
            let mut changed = proof.clone();
            for target in [&mut changed.declaration, &mut changed.declaration_name] {
                let span = target.span();
                *target = SourceRef::new(
                    envelope.repository,
                    envelope.generation,
                    SourceSpan::new(file, span.start_byte(), span.end_byte()).unwrap(),
                    hash,
                    None,
                );
            }
            assert_invalid(&changed);
        }
    }
    #[test]
    fn instance_property_declaration_codec_preserves_cross_file_and_current_same_file_sources() {
        let envelope = fixture(TypeScriptCompilerPropertyKind::InstancePropertyDeclaration);
        let proof = decode_typescript_compiler_property_envelope(&envelope).unwrap();
        let source = envelope.evidence.source.clone().unwrap();
        assert_eq!(
            proof.kind,
            TypeScriptCompilerPropertyKind::InstancePropertyDeclaration
        );
        assert_eq!(
            serde_json::to_value(proof.kind).unwrap(),
            serde_json::json!("instance_property_declaration")
        );
        assert_ne!(source.span().file(), proof.declaration.span().file());
        for file in [source.span().file(), proof.declaration.span().file()] {
            assert!(envelope.evidence.derivation.contains(&FactRef::File(file)));
        }
        let encode = |changed: &TypeScriptCompilerProperty| {
            new_typescript_compiler_property_envelope(
                envelope.repository,
                envelope.generation,
                envelope.provenance,
                source.clone(),
                changed,
                &envelope.evidence.derivation,
            )
        };
        let mut same_file = proof.clone();
        for target in [&mut same_file.declaration, &mut same_file.declaration_name] {
            let span = target.span();
            *target = SourceRef::new(
                envelope.repository,
                envelope.generation,
                SourceSpan::new(source.span().file(), span.start_byte(), span.end_byte()).unwrap(),
                source.content_hash(),
                None,
            );
        }
        let same_file_envelope = encode(&same_file).unwrap();
        assert_eq!(
            decode_typescript_compiler_property_envelope(&same_file_envelope).unwrap(),
            same_file
        );
        let mut stale = same_file.clone();
        for target in [&mut stale.declaration, &mut stale.declaration_name] {
            *target = SourceRef::new(
                envelope.repository,
                envelope.generation,
                target.span(),
                content_hash(b"previous source"),
                None,
            );
        }
        assert!(encode(&stale).is_err());
        let mut foreign = proof.clone();
        foreign.declaration = SourceRef::new(
            envelope.repository,
            GenerationId::from_bytes([99; 20]),
            proof.declaration.span(),
            proof.declaration.content_hash(),
            None,
        );
        assert!(encode(&foreign).is_err());
        let mut mismatched_name = proof.clone();
        mismatched_name.declaration_name = SourceRef::new(
            envelope.repository,
            envelope.generation,
            proof.declaration_name.span(),
            content_hash(b"different name source"),
            None,
        );
        assert!(encode(&mismatched_name).is_err());
        let mut changed_payload = envelope;
        changed_payload.payload = changed_payload
            .payload
            .replace("instance_property_declaration", "property_declaration");
        assert!(decode_typescript_compiler_property_envelope(&changed_payload).is_err());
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
