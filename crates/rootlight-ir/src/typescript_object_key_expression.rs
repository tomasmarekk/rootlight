//! Source-owned expressions for computed TypeScript object-literal keys.
//! Expression retention is independent of optional key-identity certificates and
//! never claims an evaluated property name, binding target or runtime value.

use rootlight_ids::{FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};

/// Namespace for an authored computed object-key expression without evaluation.
pub const TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE: &str =
    "rootlight.typescript_object_key_expression";

/// Maximum encoded bytes for one fixed-shape object-key expression payload.
pub const MAX_TYPESCRIPT_OBJECT_KEY_EXPRESSION_BYTES: usize = 4096;

/// Evaluation state of a retained source expression, separate from key identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeScriptObjectKeyValue {
    /// The producer retained syntax without evaluating its resulting property key.
    /// Independent literal or unique-symbol certificates may refine its identity.
    Unevaluated,
}

/// An existing source-owned Field's authored computed-key expression.
///
/// The authorized Parser producer establishes a clean direct object-literal
/// property and its exact syntax witnesses. This payload proves neither a static
/// name nor a runtime-dependent value: absence of evaluation is explicit even
/// when another retained certificate independently refines the key identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptObjectKeyExpression {
    /// Existing source-owned computed Field; expression retention does not rename it.
    pub field: SymbolId,
    /// Complete bracketed NAME at the beginning of the Field's FULL source.
    pub bracketed_name: SourceSpan,
    /// Nonempty authored expression strictly inside the brackets.
    pub expression: SourceSpan,
    /// Explicit absence of expression evaluation by this source-only producer.
    pub value: TypeScriptObjectKeyValue,
}

/// Invalid, noncanonical or unsupported source object-key expression evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript object-key expression evidence")]
pub struct TypeScriptObjectKeyExpressionError;

/// Encodes a source expression under the existing Field's exact FULL source.
///
/// The bracketed NAME starts at FULL and ends before its value-bearing remainder;
/// the nonempty expression lies strictly inside the brackets. Canonical parents
/// contain only the physical File and existing Field. The caller authorizes the
/// Parser producer; construction authenticates shape and ownership, not syntax.
///
/// # Errors
/// Rejects foreign ownership, empty or cross-file witnesses, invalid nesting,
/// oversized payloads and serialization failures.
pub fn new_typescript_object_key_expression_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    expression: &TypeScriptObjectKeyExpression,
) -> Result<ExtensionEnvelope, TypeScriptObjectKeyExpressionError> {
    let full = source.span();
    let bracket = expression.bracketed_name;
    let inner = expression.expression;
    if source.repository() != repository
        || source.generation() != generation
        || full.start_byte() >= full.end_byte()
        || bracket.file() != full.file()
        || bracket.start_byte() != full.start_byte()
        || bracket.end_byte() >= full.end_byte()
        || inner.file() != full.file()
        || inner.start_byte() >= inner.end_byte()
        || inner.start_byte() <= bracket.start_byte()
        || inner.end_byte() >= bracket.end_byte()
    {
        return Err(TypeScriptObjectKeyExpressionError);
    }
    let payload =
        serde_json::to_string(expression).map_err(|_| TypeScriptObjectKeyExpressionError)?;
    if payload.len() > MAX_TYPESCRIPT_OBJECT_KEY_EXPRESSION_BYTES {
        return Err(TypeScriptObjectKeyExpressionError);
    }
    let mut derivation = vec![
        FactRef::File(full.file()),
        FactRef::Entity(expression.field),
    ];
    derivation.sort_unstable();
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptObjectKeyExpressionError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_object_key_expression/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE.to_owned(),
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

/// Decodes and authenticates the exact canonical source-expression envelope.
///
/// Successful decoding establishes neither producer trust nor the matching
/// retained Field, Definition or source syntax; consumers must join those facts.
///
/// # Errors
/// Rejects unsupported versions, unknown fields or evaluation states, invalid
/// bounds and any mutation of identity, source, provenance, payload or parents.
pub fn decode_typescript_object_key_expression_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptObjectKeyExpression, TypeScriptObjectKeyExpressionError> {
    if envelope.namespace != TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
        || envelope.payload.len() > MAX_TYPESCRIPT_OBJECT_KEY_EXPRESSION_BYTES
    {
        return Err(TypeScriptObjectKeyExpressionError);
    }
    let expression =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptObjectKeyExpressionError)?;
    let expected = new_typescript_object_key_expression_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptObjectKeyExpressionError)?,
        &expression,
    )?;
    if expected != *envelope {
        return Err(TypeScriptObjectKeyExpressionError);
    }
    Ok(expression)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, content_hash};

    fn fixture() -> ExtensionEnvelope {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        new_typescript_object_key_expression_envelope(
            repository,
            generation,
            FactId::from_bytes([4; 20]),
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 20, 43).unwrap(),
                content_hash(b"source"),
                None,
            ),
            &TypeScriptObjectKeyExpression {
                field: SymbolId::from_bytes([5; 20]),
                bracketed_name: SourceSpan::new(file, 20, 34).unwrap(),
                expression: SourceSpan::new(file, 21, 33).unwrap(),
                value: TypeScriptObjectKeyValue::Unevaluated,
            },
        )
        .unwrap()
    }

    #[test]
    fn object_key_expression_authenticates_envelope_and_explicit_unevaluated_state() {
        let original = fixture();
        let expression = decode_typescript_object_key_expression_envelope(&original).unwrap();
        assert_eq!(expression.value, TypeScriptObjectKeyValue::Unevaluated);
        assert_eq!(
            original.evidence.derivation,
            vec![
                FactRef::File(expression.expression.file()),
                FactRef::Entity(expression.field)
            ]
        );
        let mut payload: serde_json::Value = serde_json::from_str(&original.payload).unwrap();
        assert_eq!(payload["value"], "unevaluated");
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
                let mut value = decode_typescript_object_key_expression_envelope(e).unwrap();
                value.field = SymbolId::from_bytes([9; 20]);
                e.payload = serde_json::to_string(&value).unwrap();
            },
            |e: &mut ExtensionEnvelope| {
                let mut value = decode_typescript_object_key_expression_envelope(e).unwrap();
                value.expression = SourceSpan::new(value.expression.file(), 22, 33).unwrap();
                e.payload = serde_json::to_string(&value).unwrap();
            },
            |e: &mut ExtensionEnvelope| e.payload.push(' '),
            |e: &mut ExtensionEnvelope| {
                e.payload = " ".repeat(MAX_TYPESCRIPT_OBJECT_KEY_EXPRESSION_BYTES + 1)
            },
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_object_key_expression_envelope(&changed).is_err());
        }
        for value in [
            serde_json::json!("known"),
            serde_json::json!({"unevaluated": true}),
        ] {
            payload["value"] = value;
            let mut changed = original.clone();
            changed.payload = serde_json::to_string(&payload).unwrap();
            assert!(decode_typescript_object_key_expression_envelope(&changed).is_err());
        }
        payload["value"] = "unevaluated".into();
        payload["target"] = serde_json::json!(expression.field);
        let mut changed = original;
        changed.payload = serde_json::to_string(&payload).unwrap();
        assert!(decode_typescript_object_key_expression_envelope(&changed).is_err());
    }

    #[test]
    fn object_key_expression_rejects_empty_cross_file_and_non_nested_sources() {
        let original = fixture();
        let source = original.evidence.source.clone().unwrap();
        let expression = decode_typescript_object_key_expression_envelope(&original).unwrap();
        for mutate in [
            |e: &mut TypeScriptObjectKeyExpression| {
                e.bracketed_name = SourceSpan::new(e.expression.file(), 19, 34).unwrap()
            },
            |e: &mut TypeScriptObjectKeyExpression| {
                e.bracketed_name = SourceSpan::new(e.expression.file(), 20, 43).unwrap()
            },
            |e: &mut TypeScriptObjectKeyExpression| {
                e.bracketed_name = SourceSpan::new(FileId::from_bytes([9; 20]), 20, 34).unwrap()
            },
            |e: &mut TypeScriptObjectKeyExpression| e.expression = e.bracketed_name,
            |e: &mut TypeScriptObjectKeyExpression| {
                e.expression = SourceSpan::new(e.expression.file(), 21, 21).unwrap()
            },
            |e: &mut TypeScriptObjectKeyExpression| {
                e.expression = SourceSpan::new(e.expression.file(), 20, 33).unwrap()
            },
            |e: &mut TypeScriptObjectKeyExpression| {
                e.expression = SourceSpan::new(e.expression.file(), 21, 34).unwrap()
            },
            |e: &mut TypeScriptObjectKeyExpression| {
                e.expression = SourceSpan::new(FileId::from_bytes([9; 20]), 21, 33).unwrap()
            },
        ] {
            let mut changed = expression;
            mutate(&mut changed);
            assert!(
                new_typescript_object_key_expression_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    source.clone(),
                    &changed,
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
                SourceSpan::new(source.span().file(), 20, 20).unwrap(),
                source.content_hash(),
                None,
            ),
        ] {
            assert!(
                new_typescript_object_key_expression_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    source,
                    &expression,
                )
                .is_err()
            );
        }
    }
}
