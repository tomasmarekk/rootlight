//! Source-owned expressions for computed TypeScript object-literal keys.
//! Expression retention is independent of optional key-identity certificates.
//! A proved Parameter receiver records runtime input without asserting an
//! evaluated property name, member declaration or runtime value.

use rootlight_ids::{FactId, GenerationId, RepositoryId, SymbolId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, SourceRef, SourceSpan,
};

/// Namespace for an authored computed object-key expression and its value boundary.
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
    /// A supported direct Parameter-member operation with an unknown runtime key.
    ///
    /// The producer joins the receiver to an existing same-owner Parameter and
    /// proves a clean non-optional member expression. This identifies the runtime
    /// input, not a static property name, member declaration or evaluated value.
    RuntimeDependentParameterMember {
        /// Existing Parameter selected by the receiver's exact lexical binding.
        parameter: SymbolId,
        /// Complete bare receiver identifier at the expression's beginning.
        receiver: SourceSpan,
        /// Complete authored member name at the expression's end.
        member_name: SourceSpan,
    },
}

/// An existing source-owned Field's authored computed-key expression.
///
/// The authorized Parser producer establishes a clean direct object-literal
/// property and its exact syntax witnesses. A supported Parameter-member outcome
/// records its source input while leaving the runtime key unknown. This payload
/// never supplies a static name or evaluated value; independent certificates may
/// refine key identity without replacing this written expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptObjectKeyExpression {
    /// Existing source-owned computed Field; expression retention does not rename it.
    pub field: SymbolId,
    /// Complete bracketed NAME at the beginning of the Field's FULL source.
    pub bracketed_name: SourceSpan,
    /// Nonempty authored expression strictly inside the brackets.
    pub expression: SourceSpan,
    /// Supported source operation or explicit absence of expression evaluation.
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
/// contain the physical File, existing Field and, for the supported direct-member
/// outcome, its Parameter. Receiver and member witnesses bound the whole inner
/// expression with a nonempty separator between them. The caller authorizes the
/// Parser producer; construction authenticates geometry and ownership, not the
/// syntax, actual Parameter or lexical binding asserted by that producer.
/// Version 1 preserves the original unevaluated payload; supported Parameter-member
/// operations use version 2 and a separate identity domain.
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
    if let TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
        parameter,
        receiver,
        member_name,
    } = expression.value
        && (parameter == expression.field
            || receiver.file() != inner.file()
            || member_name.file() != inner.file()
            || receiver.start_byte() != inner.start_byte()
            || member_name.end_byte() != inner.end_byte()
            || receiver.start_byte() >= receiver.end_byte()
            || member_name.start_byte() >= member_name.end_byte()
            || receiver.end_byte() >= member_name.start_byte())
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
    if let TypeScriptObjectKeyValue::RuntimeDependentParameterMember { parameter, .. } =
        expression.value
    {
        derivation.push(FactRef::Entity(parameter));
    }
    derivation.sort_unstable();
    let (version, identity_domain) = match expression.value {
        TypeScriptObjectKeyValue::Unevaluated => {
            ("1", "rootlight.typescript_object_key_expression/v1")
        }
        TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. } => {
            ("2", "rootlight.typescript_object_key_expression/v2")
        }
    };
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE,
        version,
        repository,
        generation,
        provenance,
        &source,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptObjectKeyExpressionError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact(identity_domain, &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE.to_owned(),
        version: version.to_owned(),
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
/// retained Field, Definition, Parameter, binding or source syntax; consumers must
/// join those facts before accepting a supported operation.
/// Only version 1 unevaluated expressions and version 2 Parameter-member outcomes
/// are canonical; a known value paired with the other version is rejected.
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
        assert_eq!(original.version, "1");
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

    #[test]
    fn parameter_member_outcome_authenticates_runtime_input_without_a_static_key() {
        let original = fixture();
        let source = original.evidence.source.clone().unwrap();
        let mut expression = decode_typescript_object_key_expression_envelope(&original).unwrap();
        let parameter = SymbolId::from_bytes([6; 20]);
        expression.value = TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
            parameter,
            receiver: SourceSpan::new(expression.expression.file(), 21, 28).unwrap(),
            member_name: SourceSpan::new(expression.expression.file(), 29, 33).unwrap(),
        };
        let envelope = new_typescript_object_key_expression_envelope(
            original.repository,
            original.generation,
            original.provenance,
            source,
            &expression,
        )
        .unwrap();
        assert_eq!(
            decode_typescript_object_key_expression_envelope(&envelope).unwrap(),
            expression
        );
        let mut expected = vec![
            FactRef::File(expression.expression.file()),
            FactRef::Entity(expression.field),
            FactRef::Entity(parameter),
        ];
        expected.sort_unstable();
        assert_eq!(envelope.evidence.derivation, expected);
        assert_eq!(envelope.version, "2");
        assert_ne!(envelope.id, original.id);
        let payload: serde_json::Value = serde_json::from_str(&envelope.payload).unwrap();
        let variant = &payload["value"]["runtime_dependent_parameter_member"];
        assert_eq!(variant["parameter"], serde_json::json!(parameter));
        assert!(payload.get("target").is_none());
        for mutate in [
            |e: &mut ExtensionEnvelope| e.evidence.derivation.pop().map(|_| ()).unwrap(),
            |e: &mut ExtensionEnvelope| e.version = "1".into(),
            |e: &mut ExtensionEnvelope| e.version = "3".into(),
            |e: &mut ExtensionEnvelope| {
                let mut value = decode_typescript_object_key_expression_envelope(e).unwrap();
                if let TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
                    parameter, ..
                } = &mut value.value
                {
                    *parameter = SymbolId::from_bytes([7; 20]);
                }
                e.payload = serde_json::to_string(&value).unwrap();
            },
            |e: &mut ExtensionEnvelope| {
                let mut value = decode_typescript_object_key_expression_envelope(e).unwrap();
                if let TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
                    receiver, ..
                } = &mut value.value
                {
                    *receiver = SourceSpan::new(receiver.file(), 21, 27).unwrap();
                }
                e.payload = serde_json::to_string(&value).unwrap();
            },
            |e: &mut ExtensionEnvelope| {
                let mut value = decode_typescript_object_key_expression_envelope(e).unwrap();
                value.value = TypeScriptObjectKeyValue::Unevaluated;
                e.payload = serde_json::to_string(&value).unwrap();
            },
        ] {
            let mut changed = envelope.clone();
            mutate(&mut changed);
            assert!(decode_typescript_object_key_expression_envelope(&changed).is_err());
        }
        let mut payload = payload;
        payload["value"]["runtime_dependent_parameter_member"]["member_target"] =
            serde_json::json!(parameter);
        let mut changed = envelope;
        changed.payload = serde_json::to_string(&payload).unwrap();
        assert!(decode_typescript_object_key_expression_envelope(&changed).is_err());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&original.payload).unwrap()["value"],
            "unevaluated"
        );
        assert!(decode_typescript_object_key_expression_envelope(&original).is_ok());
    }

    #[test]
    fn parameter_member_outcome_rejects_aliases_foreign_and_non_direct_geometry() {
        let original = fixture();
        let source = original.evidence.source.clone().unwrap();
        let mut expression = decode_typescript_object_key_expression_envelope(&original).unwrap();
        let file = expression.expression.file();
        let foreign = FileId::from_bytes([9; 20]);
        let parameter = SymbolId::from_bytes([6; 20]);
        let span = |start, end| SourceSpan::new(file, start, end).unwrap();
        for (parameter, receiver, member_name) in [
            (expression.field, span(21, 28), span(29, 33)),
            (
                parameter,
                SourceSpan::new(foreign, 21, 28).unwrap(),
                span(29, 33),
            ),
            (
                parameter,
                span(21, 28),
                SourceSpan::new(foreign, 29, 33).unwrap(),
            ),
            (parameter, span(21, 21), span(29, 33)),
            (parameter, span(21, 28), span(33, 33)),
            (parameter, span(22, 28), span(29, 33)),
            (parameter, span(21, 28), span(29, 32)),
            (parameter, span(21, 29), span(29, 33)),
            (parameter, span(21, 30), span(29, 33)),
        ] {
            expression.value = TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
                parameter,
                receiver,
                member_name,
            };
            assert!(
                new_typescript_object_key_expression_envelope(
                    original.repository,
                    original.generation,
                    original.provenance,
                    source.clone(),
                    &expression,
                )
                .is_err()
            );
        }
    }
}
