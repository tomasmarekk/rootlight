//! Project import/export names share the native adapter's strict literal codec.
//! The shared decoder preserves source spans and declines non-scalar values.

pub(super) use rootlight_adapter_sdk::decode_ecmascript_string_literal as decode;

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::AdapterError;
    use rootlight_cancel::{Cancellation, CancellationReason};

    #[test]
    fn import_literal_values_match_reviewed_strict_ecmascript_cases() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/ecmascript_import_literals.json"
        ))
        .unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let literal = case["literal"].as_str().unwrap();
            let actual = decode(literal, &Cancellation::new()).unwrap();
            assert_eq!(
                actual.as_deref(),
                case["value"].as_str(),
                "{}: {literal:?}",
                case["name"]
            );
        }
    }

    #[test]
    fn unicode_scalar_spellings_preserve_exact_values() {
        for scalar in [
            0, 0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xe000, 0xffff, 0x10000, 0x10ffff,
        ] {
            let character = char::from_u32(scalar).unwrap();
            let value = character.to_string();
            let units: String = value
                .encode_utf16()
                .map(|unit| format!("\\u{unit:04x}"))
                .collect();
            for literal in [
                format!("'{units}'"),
                format!("'\\u{{{scalar:x}}}'"),
                serde_json::to_string(&value).unwrap(),
            ] {
                assert_eq!(
                    decode(&literal, &Cancellation::new()).unwrap().as_deref(),
                    Some(value.as_str())
                );
            }
        }
    }

    #[test]
    fn cancelled_literal_decoding_preserves_the_cancellation_error() {
        let cancellation = Cancellation::new();
        cancellation.cancel(CancellationReason::ClientRequest);
        assert!(matches!(
            decode("'\\u{00000061}'", &cancellation),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        ));
    }
}
