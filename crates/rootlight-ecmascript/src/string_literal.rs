//! Strict quoted ECMAScript string decoding without replacement characters.

use std::{iter::Peekable, str::Chars};

use rootlight_cancel::{Cancellation, Cancelled};

/// Decodes one complete quoted ECMAScript string without replacing invalid scalars.
///
/// # Errors
/// Returns the original cancellation reason while inspecting input.
pub fn decode_ecmascript_string_literal(
    source: &str,
    cancellation: &Cancellation,
) -> Result<Option<String>, Cancelled> {
    let mut output = String::new();
    let valid =
        decode_ecmascript_string_literal_into::<Cancelled>(source, cancellation, |scalar| {
            output.push(scalar);
            Ok(())
        })?;
    Ok(valid.then_some(output))
}

/// Emits the decoded scalars of one complete quoted ECMAScript string.
///
/// A `false` result marks malformed input. The caller must discard any scalars
/// emitted before the failure. Keeping the emitter with the caller lets it
/// enforce its existing owned-output budget before appending a scalar.
///
/// # Errors
/// Returns the cancellation or emitter error at the point it is observed.
pub fn decode_ecmascript_string_literal_into<E: From<Cancelled>>(
    source: &str,
    cancellation: &Cancellation,
    mut emit: impl FnMut(char) -> Result<(), E>,
) -> Result<bool, E> {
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
        if emit_codepoint(&mut high_surrogate, code, &mut emit)?.is_none() {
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
) -> Result<Option<u32>, Cancelled> {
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

fn emit_codepoint<E>(
    high_surrogate: &mut Option<u32>,
    code: u32,
    emit: &mut impl FnMut(char) -> Result<(), E>,
) -> Result<Option<()>, E> {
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
        emit(character)?;
    }
    Ok(Some(()))
}

#[cfg(test)]
mod tests {
    use rootlight_cancel::CancellationReason;

    use super::*;

    #[test]
    fn cancellation_stops_the_emitter_before_the_next_scalar() {
        let cancellation = Cancellation::new();
        let mut emitted = String::new();
        let result = decode_ecmascript_string_literal_into::<Cancelled>(
            r"'a\u{1f600}b'",
            &cancellation,
            |scalar| {
                emitted.push(scalar);
                assert!(cancellation.cancel(CancellationReason::ClientRequest));
                Ok(())
            },
        );
        assert_eq!(emitted, "a");
        assert_eq!(result, Err(cancellation.check().unwrap_err()));
    }
}
