//! Written TypeScript object spreads retain their source operand and object owner.
//! The source producer does not enumerate copied runtime properties or introduce
//! Field declarations, binding targets or copied-property relationships.

use rootlight_ids::{FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};

/// Namespace for an authored TypeScript object-literal spread operation.
pub const TYPESCRIPT_OBJECT_SPREAD_NAMESPACE: &str = "rootlight.typescript_object_spread";

/// Maximum encoded bytes for one fixed-shape object-spread payload.
pub const MAX_TYPESCRIPT_OBJECT_SPREAD_BYTES: usize = 4096;

/// Property-enumeration boundary of a retained source spread operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeScriptObjectSpreadProperties {
    /// Copied runtime properties are not enumerated by this source producer.
    /// This does not imply that the operand's value necessarily varies.
    Unexpanded,
}

/// A written spread and its existing source-owned object-literal Struct.
///
/// The authorized Parser producer establishes a clean direct object spread,
/// complete authored ellipsis and operand, and the actual retained object owner.
/// Literal operands are valid. This representation creates no Fields,
/// Definitions, binding targets or relationships for copied properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptObjectSpread {
    /// Existing source-owned object-literal Struct containing the spread.
    pub object: SymbolId,
    /// Complete nonempty physical operand after the ellipsis and any trivia.
    pub operand: SourceSpan,
    /// Explicit absence of copied-property enumeration by this producer.
    pub properties: TypeScriptObjectSpreadProperties,
}

/// Invalid, noncanonical or unsupported source object-spread evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript object-spread evidence")]
pub struct TypeScriptObjectSpreadError;

/// Encodes a spread under its exact FULL source, including authored ellipsis.
///
/// The operand begins at least three bytes after FULL starts and ends exactly at
/// FULL's end. Canonical parents contain only the physical File and existing
/// object. Construction authenticates geometry and ownership; the caller must
/// authorize the Parser producer and prove source syntax and the actual object.
///
/// # Errors
/// Rejects foreign ownership, empty or cross-file witnesses, invalid ellipsis or
/// operand geometry, oversized payloads and serialization failures.
pub fn new_typescript_object_spread_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    spread: &TypeScriptObjectSpread,
) -> Result<ExtensionEnvelope, TypeScriptObjectSpreadError> {
    let full = source.span();
    let operand = spread.operand;
    if source.repository() != repository
        || source.generation() != generation
        || full.start_byte() >= full.end_byte()
        || operand.file() != full.file()
        || operand.start_byte() >= operand.end_byte()
        || operand.end_byte() != full.end_byte()
        || operand
            .start_byte()
            .checked_sub(full.start_byte())
            .is_none_or(|prefix| prefix < 3)
    {
        return Err(TypeScriptObjectSpreadError);
    }
    let payload = serde_json::to_string(spread).map_err(|_| TypeScriptObjectSpreadError)?;
    if payload.len() > MAX_TYPESCRIPT_OBJECT_SPREAD_BYTES {
        return Err(TypeScriptObjectSpreadError);
    }
    let mut derivation = vec![FactRef::File(full.file()), FactRef::Entity(spread.object)];
    derivation.sort_unstable();
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_OBJECT_SPREAD_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptObjectSpreadError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_object_spread/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_OBJECT_SPREAD_NAMESPACE.to_owned(),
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

/// Decodes and authenticates the exact canonical source-spread envelope.
///
/// Successful decoding establishes neither producer trust nor source syntax or
/// the matching retained object; consumers must independently join those facts.
///
/// # Errors
/// Rejects unsupported versions, unknown fields or property states, invalid
/// geometry and any mutation of source, identity, provenance, payload or parents.
pub fn decode_typescript_object_spread_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptObjectSpread, TypeScriptObjectSpreadError> {
    if envelope.namespace != TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
        || envelope.payload.len() > MAX_TYPESCRIPT_OBJECT_SPREAD_BYTES
    {
        return Err(TypeScriptObjectSpreadError);
    }
    let spread =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptObjectSpreadError)?;
    let expected = new_typescript_object_spread_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptObjectSpreadError)?,
        &spread,
    )?;
    if expected != *envelope {
        return Err(TypeScriptObjectSpreadError);
    }
    Ok(spread)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, content_hash};

    fn fixture() -> ExtensionEnvelope {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        new_typescript_object_spread_envelope(
            repository,
            generation,
            FactId::from_bytes([4; 20]),
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 20, 30).unwrap(),
                content_hash(b"source"),
                None,
            ),
            &TypeScriptObjectSpread {
                object: SymbolId::from_bytes([5; 20]),
                operand: SourceSpan::new(file, 23, 30).unwrap(),
                properties: TypeScriptObjectSpreadProperties::Unexpanded,
            },
        )
        .unwrap()
    }

    #[test]
    fn object_spread_codec_authenticates_source_owner_and_unexpanded_property_boundary() {
        let original = fixture();
        let spread = decode_typescript_object_spread_envelope(&original).unwrap();
        assert_eq!(
            spread.properties,
            TypeScriptObjectSpreadProperties::Unexpanded
        );
        assert_eq!(original.version, "1");
        assert_eq!(
            original.evidence.derivation,
            vec![
                FactRef::File(spread.operand.file()),
                FactRef::Entity(spread.object)
            ]
        );
        let mut payload: serde_json::Value = serde_json::from_str(&original.payload).unwrap();
        assert_eq!(payload["properties"], "unexpanded");
        for mutate in [
            |e: &mut ExtensionEnvelope| e.namespace = "foreign".into(),
            |e: &mut ExtensionEnvelope| e.version = "2".into(),
            |e: &mut ExtensionEnvelope| e.criticality = ExtensionCriticality::Critical,
            |e: &mut ExtensionEnvelope| e.id = FactId::from_bytes([9; 20]),
            |e: &mut ExtensionEnvelope| e.repository = RepositoryId::from_bytes([9; 16]),
            |e: &mut ExtensionEnvelope| e.generation = GenerationId::from_bytes([9; 20]),
            |e: &mut ExtensionEnvelope| e.provenance = FactId::from_bytes([9; 20]),
            |e: &mut ExtensionEnvelope| e.evidence.source = None,
            |e: &mut ExtensionEnvelope| {
                let source = e.evidence.source.as_ref().unwrap();
                e.evidence.source = Some(SourceRef::new(
                    source.repository(),
                    source.generation(),
                    source.span(),
                    content_hash(b"changed source"),
                    None,
                ));
            },
            |e: &mut ExtensionEnvelope| e.evidence.derivation.clear(),
            |e: &mut ExtensionEnvelope| e.evidence.derivation.reverse(),
            |e: &mut ExtensionEnvelope| {
                let mut spread = decode_typescript_object_spread_envelope(e).unwrap();
                spread.object = SymbolId::from_bytes([9; 20]);
                e.payload = serde_json::to_string(&spread).unwrap();
            },
            |e: &mut ExtensionEnvelope| {
                let mut spread = decode_typescript_object_spread_envelope(e).unwrap();
                spread.operand = SourceSpan::new(spread.operand.file(), 24, 30).unwrap();
                e.payload = serde_json::to_string(&spread).unwrap();
            },
            |e: &mut ExtensionEnvelope| e.payload.push(' '),
            |e: &mut ExtensionEnvelope| {
                e.payload = " ".repeat(MAX_TYPESCRIPT_OBJECT_SPREAD_BYTES + 1)
            },
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_object_spread_envelope(&changed).is_err());
        }
        for value in [
            serde_json::json!("expanded"),
            serde_json::json!({"unexpanded": true}),
        ] {
            payload["properties"] = value;
            let mut changed = original.clone();
            changed.payload = serde_json::to_string(&payload).unwrap();
            assert!(decode_typescript_object_spread_envelope(&changed).is_err());
        }
        payload["properties"] = "unexpanded".into();
        payload["target"] = serde_json::json!(spread.object);
        let mut changed = original;
        changed.payload = serde_json::to_string(&payload).unwrap();
        assert!(decode_typescript_object_spread_envelope(&changed).is_err());
    }

    #[test]
    fn object_spread_codec_rejects_foreign_empty_and_incomplete_operand_geometry() {
        let original = fixture();
        let source = original.evidence.source.clone().unwrap();
        let spread = decode_typescript_object_spread_envelope(&original).unwrap();
        let file = spread.operand.file();
        for operand in [
            SourceSpan::new(FileId::from_bytes([9; 20]), 23, 30).unwrap(),
            SourceSpan::new(file, 30, 30).unwrap(),
            SourceSpan::new(file, 19, 30).unwrap(),
            SourceSpan::new(file, 20, 30).unwrap(),
            SourceSpan::new(file, 22, 30).unwrap(),
            SourceSpan::new(file, 23, 29).unwrap(),
            SourceSpan::new(file, 23, 31).unwrap(),
        ] {
            assert!(
                new_typescript_object_spread_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    source.clone(),
                    &TypeScriptObjectSpread { operand, ..spread },
                )
                .is_err()
            );
        }
        for source in [
            SourceRef::new(
                RepositoryId::from_bytes([9; 16]),
                original.generation,
                source.span(),
                source.content_hash(),
                None,
            ),
            SourceRef::new(
                original.repository,
                GenerationId::from_bytes([9; 20]),
                source.span(),
                source.content_hash(),
                None,
            ),
            SourceRef::new(
                original.repository,
                original.generation,
                SourceSpan::new(file, 20, 20).unwrap(),
                source.content_hash(),
                None,
            ),
        ] {
            assert!(
                new_typescript_object_spread_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    source,
                    &spread,
                )
                .is_err()
            );
        }
        let after_trivia = TypeScriptObjectSpread {
            operand: SourceSpan::new(file, 26, 30).unwrap(),
            ..spread
        };
        assert!(
            new_typescript_object_spread_envelope(
                original.repository,
                original.generation,
                original.provenance,
                source,
                &after_trivia,
            )
            .is_ok()
        );
    }
}
