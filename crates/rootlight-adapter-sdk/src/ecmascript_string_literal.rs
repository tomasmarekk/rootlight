//! Strict ECMAScript string values for source-backed module and export names.
//! Decoding never changes source spans; non-scalar UTF-16 values remain unavailable
//! because project names are UTF-8 and must not contain replacement characters.

use rootlight_cancel::Cancellation;
use rootlight_ecmascript::decode_ecmascript_string_literal_into;

use crate::{AdapterError, ResourceKind, SinkError};

/// Decodes one complete quoted ECMAScript string without replacing invalid scalars.
///
/// # Errors
/// Returns the existing cancellation error when cancelled while inspecting input.
pub fn decode_ecmascript_string_literal(
    source: &str,
    cancellation: &Cancellation,
) -> Result<Option<String>, AdapterError> {
    rootlight_ecmascript::decode_ecmascript_string_literal(source, cancellation)
        .map_err(AdapterError::from)
}

/// Returns the scalar relative specifier of a quoted TypeScript augmentation.
///
/// # Errors
/// Returns the existing cancellation error while inspecting the literal.
pub fn typescript_module_augmentation_name(
    source: &str,
    maximum_bytes: usize,
    cancellation: &Cancellation,
) -> Result<Option<String>, AdapterError> {
    if source.len() > maximum_bytes.min(4096) {
        return Ok(None);
    }
    Ok(
        decode_ecmascript_string_literal(source, cancellation)?.filter(|name| {
            typescript_relative_module_name(name) && !name.chars().any(char::is_control)
        }),
    )
}

/// Returns the decoded name of a bounded, exact ambient external module shell.
///
/// Pattern names and filesystem paths have independent lookup semantics.
///
/// # Errors
/// Returns the existing cancellation error while inspecting the literal.
pub fn typescript_ambient_external_module_name(
    source: &str,
    maximum_bytes: usize,
    cancellation: &Cancellation,
) -> Result<Option<String>, AdapterError> {
    if source.len() > maximum_bytes.min(4096) {
        return Ok(None);
    }
    Ok(
        decode_ecmascript_string_literal(source, cancellation)?.filter(|name| {
            let rooted_drive = matches!(name.as_bytes(), [drive, b':'] | [drive, b':', b'/', ..]
            if drive.is_ascii_alphabetic());
            !name.is_empty()
                && !name.starts_with('/')
                && !name.contains(['*', '\\'])
                && !typescript_relative_module_name(name)
                && !rooted_drive
                && !name.chars().any(char::is_control)
        }),
    )
}

fn typescript_relative_module_name(name: &str) -> bool {
    matches!(name, "." | "..")
        || ["./", "../", ".\\", "..\\"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Decodes one literal after admitting its complete bounded output buffer.
///
/// The returned byte count is the reserved output capacity, including when the
/// literal is invalid and no value is retained. The decoded scalar UTF-8 bytes
/// never exceed the quoted source length, so no growth is needed after admission.
///
/// # Errors
/// Returns cancellation, allocation/accounting failure, or a typed reported-memory
/// limit error before output growth exceeds `maximum_owned_bytes`.
pub fn decode_ecmascript_string_literal_with_owned_limit(
    source: &str,
    maximum_owned_bytes: usize,
    cancellation: &Cancellation,
) -> Result<(Option<String>, usize), AdapterError> {
    cancellation.check()?;
    require_owned(source.len(), maximum_owned_bytes)?;
    let mut output = String::new();
    output
        .try_reserve_exact(source.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    let owned = output.capacity();
    require_owned(owned, maximum_owned_bytes)?;
    let valid =
        decode_ecmascript_string_literal_into::<AdapterError>(source, cancellation, |scalar| {
            let bytes = output
                .len()
                .checked_add(scalar.len_utf8())
                .ok_or(SinkError::AccountingOverflow)?;
            require_owned(bytes, owned)?;
            output.push(scalar);
            Ok(())
        })?;
    Ok((valid.then_some(output), owned))
}

fn require_owned(observed: usize, limit: usize) -> Result<(), AdapterError> {
    if observed > limit {
        Err(AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::ReportedMemoryBytes,
            observed,
            limit,
        }))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambient_external_names_decode_without_admitting_patterns_or_paths() {
        let cancellation = Cancellation::new();
        for (source, name) in [
            ("'de-indent'", "de-indent"),
            (r#""@scope/pack\u0061ge/subpath""#, "@scope/package/subpath"),
            ("'node:fs'", "node:fs"),
        ] {
            assert_eq!(
                typescript_ambient_external_module_name(source, source.len(), &cancellation)
                    .unwrap()
                    .as_deref(),
                Some(name)
            );
            assert_eq!(
                typescript_ambient_external_module_name(source, source.len() - 1, &cancellation)
                    .unwrap(),
                None
            );
        }
        for source in [
            "''",
            "'.'",
            "'..'",
            "'./local'",
            "'../local'",
            "'/rooted'",
            "'C:/rooted'",
            r"'C:\\rooted'",
            r"'\u002a.vue'",
            r"'\0'",
            r"'\uD800'",
            "'truncated",
        ] {
            assert_eq!(
                typescript_ambient_external_module_name(source, 4096, &cancellation).unwrap(),
                None,
                "{source}"
            );
        }
        assert_eq!(
            typescript_module_augmentation_name(r"'\u002e/local'", 4096, &cancellation)
                .unwrap()
                .as_deref(),
            Some("./local")
        );
    }

    #[test]
    fn legacy_decimal_escape_spellings_are_declined_by_both_decoders() {
        for source in [r"'\1'", r"'\8'"] {
            let cancellation = Cancellation::new();
            assert_eq!(
                decode_ecmascript_string_literal(source, &cancellation).unwrap(),
                None
            );
            let (decoded, _) = decode_ecmascript_string_literal_with_owned_limit(
                source,
                source.len(),
                &cancellation,
            )
            .unwrap();
            assert_eq!(decoded, None);
        }
    }

    #[test]
    fn owned_literal_decoder_preserves_values_and_admits_before_reserving() {
        for source in [
            "'./events'",
            "'./\\u0065vents'",
            "'\\uD800'",
            "'\\uD83D\\uDE00'",
        ] {
            let cancellation = Cancellation::new();
            let ordinary = decode_ecmascript_string_literal(source, &cancellation).unwrap();
            let (bounded, owned) = decode_ecmascript_string_literal_with_owned_limit(
                source,
                source.len() + 64,
                &cancellation,
            )
            .unwrap();
            assert_eq!(bounded, ordinary);
            assert!(owned >= source.len() && owned <= source.len() + 64);
            assert!(matches!(
                decode_ecmascript_string_literal_with_owned_limit(
                    source,
                    source.len() - 1,
                    &cancellation
                ),
                Err(AdapterError::Sink(SinkError::StreamLimit {
                    resource: ResourceKind::ReportedMemoryBytes,
                    ..
                }))
            ));
        }
    }
}
