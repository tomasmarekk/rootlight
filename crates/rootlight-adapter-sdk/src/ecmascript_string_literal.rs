//! Strict ECMAScript string values for source-backed module and export names.
//! Decoding never changes source spans; non-scalar UTF-16 values remain unavailable
//! because project names are UTF-8 and must not contain replacement characters.

use std::{iter::Peekable, str::Chars};

use crate::{AdapterError, ResourceKind, SinkError};
use rootlight_cancel::Cancellation;

/// Decodes one complete quoted ECMAScript string without replacing invalid scalars.
///
/// # Errors
/// Returns the existing cancellation error when cancelled while inspecting input.
pub fn decode_ecmascript_string_literal(
    source: &str,
    cancellation: &Cancellation,
) -> Result<Option<String>, AdapterError> {
    let mut output = String::new();
    let valid = decode_into(source, &mut output, None, cancellation)?;
    Ok(valid.then_some(output))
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
            let relative = matches!(name.as_str(), "." | "..")
                || ["./", "../", ".\\", "..\\"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix));
            relative && !name.chars().any(char::is_control)
        }),
    )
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
    let valid = decode_into(source, &mut output, Some(owned), cancellation)?;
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

fn decode_into(
    source: &str,
    output: &mut String,
    maximum_owned_bytes: Option<usize>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(quote @ ('\'' | '"')) = source.chars().next() else {
        return Ok(false);
    };
    let Some(inner) = source
        .strip_prefix(quote)
        .and_then(|text| text.strip_suffix(quote))
    else {
        return Ok(false);
    };
    let mut chars = inner.chars().peekable();
    let mut high_surrogate = None;
    while let Some(character) = chars.next() {
        cancellation.check()?;
        let code = if character == '\\' {
            let Some(escaped) = chars.next() else {
                return Ok(false);
            };
            match escaped {
                '\n' | '\u{2028}' | '\u{2029}' => continue,
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    continue;
                }
                'b' => 0x08,
                't' => 0x09,
                'n' => 0x0a,
                'v' => 0x0b,
                'f' => 0x0c,
                'r' => 0x0d,
                '0' if chars.peek().is_none_or(|next| !next.is_ascii_digit()) => 0,
                '0'..='9' => return Ok(false),
                'x' => {
                    let Some(value) = hex_digits(&mut chars, 2) else {
                        return Ok(false);
                    };
                    value
                }
                'u' => {
                    let Some(value) = unicode_escape(&mut chars, cancellation)? else {
                        return Ok(false);
                    };
                    value
                }
                other => u32::from(other),
            }
        } else if character == quote || matches!(character, '\r' | '\n') {
            return Ok(false);
        } else {
            u32::from(character)
        };
        if append_codepoint(output, &mut high_surrogate, code, maximum_owned_bytes)?.is_none() {
            return Ok(false);
        }
    }
    Ok(high_surrogate.is_none())
}

fn hex_digits(chars: &mut Peekable<Chars<'_>>, count: usize) -> Option<u32> {
    let mut value = 0_u32;
    for _ in 0..count {
        value = value
            .checked_mul(16)?
            .checked_add(chars.next()?.to_digit(16)?)?;
    }
    Some(value)
}

fn unicode_escape(
    chars: &mut Peekable<Chars<'_>>,
    cancellation: &Cancellation,
) -> Result<Option<u32>, AdapterError> {
    if chars.peek() != Some(&'{') {
        return Ok(hex_digits(chars, 4));
    }
    chars.next();
    let mut value = 0_u32;
    let mut has_digit = false;
    for character in chars.by_ref() {
        cancellation.check()?;
        if character == '}' {
            return Ok(has_digit.then_some(value));
        }
        let Some(next) = character
            .to_digit(16)
            .and_then(|digit| value.checked_mul(16)?.checked_add(digit))
            .filter(|value| *value <= 0x10_ffff)
        else {
            return Ok(None);
        };
        value = next;
        has_digit = true;
    }
    Ok(None)
}

fn append_codepoint(
    output: &mut String,
    high_surrogate: &mut Option<u32>,
    code: u32,
    maximum_owned_bytes: Option<usize>,
) -> Result<Option<()>, AdapterError> {
    let character = if let Some(high) = high_surrogate.take() {
        if !(0xdc00..=0xdfff).contains(&code) {
            return Ok(None);
        }
        // The checked surrogate ranges keep this reconstruction within scalar bounds.
        let scalar = 0x10000 + ((high - 0xd800) << 10) + (code - 0xdc00);
        let Some(character) = char::from_u32(scalar) else {
            return Ok(None);
        };
        Some(character)
    } else if (0xd800..=0xdbff).contains(&code) {
        *high_surrogate = Some(code);
        None
    } else {
        let Some(character) = char::from_u32(code) else {
            return Ok(None);
        };
        Some(character)
    };
    if let Some(character) = character {
        if let Some(limit) = maximum_owned_bytes {
            let bytes = output
                .len()
                .checked_add(character.len_utf8())
                .ok_or(SinkError::AccountingOverflow)?;
            require_owned(bytes, limit)?;
        }
        output.push(character);
    }
    Ok(Some(()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
