//! Private identity bytes for source-certified TypeScript declarations.
//! Token framing preserves lexical distinctions without evaluating TypeScript types.

use rootlight_cancel::{Cancellation, Cancelled};

use crate::{AdapterError, SinkError, canonical_ecmascript_identifier};

const OVERLOAD_DOMAIN: &[u8] = b"rootlight.typescript-written-overload/1\0";
const STATIC_DOMAIN: &[u8] = b"rootlight.typescript-static-method/1\0";

/// Separates constructor parameter-property Fields from ordinary Class Fields.
pub const TYPESCRIPT_PARAMETER_PROPERTY_FIELD_DISCRIMINATOR: &[u8] =
    b"rootlight.typescript-parameter-property-field/1\0";

/// Keys ordinary static Class Fields independently of the instance slot.
pub const TYPESCRIPT_STATIC_CLASS_FIELD_DISCRIMINATOR: &[u8] =
    b"rootlight.typescript-static-class-field/1\0";

const MAX_NESTING: usize = 128;

/// Encodes the three exact decoded source pieces of a written overload header.
///
/// The caller proves clean native CST ownership. `generic_prefix` is the text
/// after the own name and before the formal list; `formals` includes its outer
/// parentheses; `return_tail` includes any colon and terminal semicolon. Only
/// outside whitespace/comments and one final semicolon are discarded. Literal
/// bytes, token boundaries and part boundaries remain distinct. This is a
/// lexical discriminator, not semantic type or escape normalization.
///
/// Combined input, output and owned workspace each stay within `maximum_bytes`.
/// Scanning is linear and cancellable, with fixed delimiter stacks bounded to
/// 128 levels. Unsupported lexical forms, malformed framing, excess nesting or
/// quotas return `None`; callers must refuse rather than use a weaker key.
///
/// # Errors
/// Returns cancellation or bounded allocation failure. No partial key is returned.
pub fn typescript_overload_discriminator(
    generic_prefix: &str,
    formals: &str,
    return_tail: &str,
    maximum_bytes: usize,
    cancellation: &Cancellation,
) -> Result<Option<Vec<u8>>, AdapterError> {
    finish((|| {
        let parts = [generic_prefix, formals, return_tail];
        let mut work = Work::new(&parts, maximum_bytes, cancellation)?;
        let mut count = Encoder::count(maximum_bytes, cancellation);
        encode_overload(&parts, &mut count, &mut work)?;
        let mut output = Encoder::output(count.length, maximum_bytes, cancellation)?;
        encode_overload(&parts, &mut output, &mut work)?;
        output.bytes.ok_or(Failure::Rejected)
    })())
}

/// Classifies a decoded Class Method name prefix without conflating `static()`.
///
/// `Some(true)` means exactly the keyword `static` outside trivia; `Some(false)`
/// means a lexically valid other/empty prefix. Malformed, unsupported or excessive
/// input returns `None`, distinct from an unrelated prefix. No source is changed.
///
/// # Errors
/// Returns cancellation. The lexer owns no dynamic workspace.
pub fn typescript_static_method_prefix(
    prefix: &str,
    maximum_bytes: usize,
    cancellation: &Cancellation,
) -> Result<Option<bool>, AdapterError> {
    finish((|| {
        let mut work = Work::new(&[prefix], maximum_bytes, cancellation)?;
        exact_keyword_prefix(prefix, "static", &mut work)
    })())
}

/// Verifies a bodyless Function's exact `function` or `async function` prefix.
///
/// The caller supplies Declaration.start..ownNAME.start, excluding outer export
/// or declare wrappers. Only these keyword sequences and outside trivia are accepted.
/// `Some(false)` is a different valid token sequence; malformed/over-budget input
/// is `None`. Either result must refuse this own-name certificate.
///
/// # Errors
/// Returns cancellation. The lexer owns no dynamic workspace.
pub fn typescript_function_signature_prefix(
    prefix: &str,
    maximum_bytes: usize,
    cancellation: &Cancellation,
) -> Result<Option<bool>, AdapterError> {
    finish((|| {
        let mut work = Work::new(&[prefix], maximum_bytes, cancellation)?;
        let mut offset = 0;
        let first = next_token(prefix, &mut offset, &mut work)?;
        let remaining =
            if first.is_some_and(|token| token.kind == Kind::Identifier && token.text == "async") {
                &prefix[offset..]
            } else {
                prefix
            };
        exact_keyword_prefix(remaining, "function", &mut work)
    })())
}

/// Adds a static-role domain to an existing canonical Method formal key.
///
/// The modifier prefix must contain exactly `static` outside trivia. The
/// `canonical_formals` payload is copied literally, never re-lexed or passed
/// through another signature normalizer. Empty/malformed/over-budget input
/// returns `None`. Instance Methods bypass this function and retain their keys.
/// Combined input, output and owned workspace each obey `maximum_bytes`.
///
/// # Errors
/// Returns cancellation or bounded allocation failure, never a partial key.
pub fn typescript_static_method_discriminator(
    modifier_prefix: &str,
    canonical_formals: &str,
    maximum_bytes: usize,
    cancellation: &Cancellation,
) -> Result<Option<Vec<u8>>, AdapterError> {
    finish((|| {
        let mut work = Work::new(
            &[modifier_prefix, canonical_formals],
            maximum_bytes,
            cancellation,
        )?;
        if canonical_formals.is_empty()
            || !exact_keyword_prefix(modifier_prefix, "static", &mut work)?
        {
            return Err(Failure::Rejected);
        }
        let length = STATIC_DOMAIN
            .len()
            .checked_add(8)
            .and_then(|length| length.checked_add(canonical_formals.len()))
            .ok_or(Failure::Rejected)?;
        let mut output = Encoder::output(length, maximum_bytes, cancellation)?;
        output.put(STATIC_DOMAIN)?;
        output.put_length(canonical_formals.len())?;
        output.put(canonical_formals.as_bytes())?;
        output.bytes.ok_or(Failure::Rejected)
    })())
}

enum Failure {
    Rejected,
    Adapter(AdapterError),
}

impl From<Cancelled> for Failure {
    fn from(error: Cancelled) -> Self {
        Self::Adapter(error.into())
    }
}

fn finish<T>(result: Result<T, Failure>) -> Result<Option<T>, AdapterError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Failure::Rejected) => Ok(None),
        Err(Failure::Adapter(error)) => Err(error),
    }
}

struct Work<'a> {
    cancellation: &'a Cancellation,
    remaining: usize,
    steps: usize,
}

impl<'a> Work<'a> {
    fn new(
        parts: &[&str],
        maximum: usize,
        cancellation: &'a Cancellation,
    ) -> Result<Self, Failure> {
        cancellation.check()?;
        let input = parts
            .iter()
            .try_fold(0usize, |total, part| total.checked_add(part.len()))
            .ok_or(Failure::Rejected)?;
        if input > maximum {
            return Err(Failure::Rejected);
        }
        Ok(Self {
            cancellation,
            remaining: input
                .checked_mul(16)
                .and_then(|n| n.checked_add(256))
                .ok_or(Failure::Rejected)?,
            steps: 0,
        })
    }

    fn tick(&mut self) -> Result<(), Failure> {
        if self.steps.is_multiple_of(256) {
            self.cancellation.check()?;
        }
        self.steps += 1;
        self.remaining = self.remaining.checked_sub(1).ok_or(Failure::Rejected)?;
        Ok(())
    }
}

struct Encoder<'a> {
    bytes: Option<Vec<u8>>,
    length: usize,
    maximum: usize,
    cancellation: &'a Cancellation,
}

impl<'a> Encoder<'a> {
    fn count(maximum: usize, cancellation: &'a Cancellation) -> Self {
        Self {
            bytes: None,
            length: 0,
            maximum,
            cancellation,
        }
    }

    fn output(
        length: usize,
        maximum: usize,
        cancellation: &'a Cancellation,
    ) -> Result<Self, Failure> {
        cancellation.check()?;
        if length > maximum {
            return Err(Failure::Rejected);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Failure::Adapter(SinkError::AllocationFailed.into()))?;
        Ok(Self {
            bytes: Some(bytes),
            length: 0,
            maximum,
            cancellation,
        })
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.length = self
            .length
            .checked_add(bytes.len())
            .filter(|n| *n <= self.maximum)
            .ok_or(Failure::Rejected)?;
        if let Some(output) = &mut self.bytes {
            for chunk in bytes.chunks(4096) {
                self.cancellation.check()?;
                output.extend_from_slice(chunk);
            }
        }
        Ok(())
    }

    fn put_length(&mut self, length: usize) -> Result<(), Failure> {
        self.put(
            &u64::try_from(length)
                .map_err(|_| Failure::Rejected)?
                .to_be_bytes(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Identifier = 1,
    Number = 2,
    Quoted = 3,
    Template = 4,
    Punctuation = 5,
}

#[derive(Clone, Copy)]
struct Token<'a> {
    kind: Kind,
    text: &'a str,
}

struct Delimiters {
    closers: [u8; MAX_NESTING],
    length: usize,
}

impl Delimiters {
    fn new() -> Self {
        Self {
            closers: [0; MAX_NESTING],
            length: 0,
        }
    }

    fn push(&mut self, closer: u8) -> Result<(), Failure> {
        let slot = self.closers.get_mut(self.length).ok_or(Failure::Rejected)?;
        *slot = closer;
        self.length += 1;
        Ok(())
    }

    fn close(&mut self, closer: u8) -> Result<(), Failure> {
        self.length = self.length.checked_sub(1).ok_or(Failure::Rejected)?;
        if self.closers[self.length] != closer {
            return Err(Failure::Rejected);
        }
        Ok(())
    }

    fn observe(&mut self, text: &str) -> Result<(), Failure> {
        match text {
            "(" => self.push(b')'),
            "[" => self.push(b']'),
            "{" => self.push(b'}'),
            "<" => self.push(b'>'),
            ")" => self.close(b')'),
            "]" => self.close(b']'),
            "}" => self.close(b'}'),
            ">" => self.close(b'>'),
            _ => Ok(()),
        }
    }
}

fn encode_overload(
    parts: &[&str; 3],
    output: &mut Encoder<'_>,
    work: &mut Work<'_>,
) -> Result<(), Failure> {
    output.put(OVERLOAD_DOMAIN)?;
    for (part, text) in parts.iter().enumerate() {
        output.put(&[u8::try_from(part).map_err(|_| Failure::Rejected)?])?;
        let length_offset = output.length;
        output.put_length(0)?;
        let content_start = output.length;
        let mut offset = 0;
        let mut delimiters = Delimiters::new();
        let mut tokens = 0usize;
        let mut terminal = false;
        let mut closed_outer = false;
        while let Some(token) = next_token(text, &mut offset, work)? {
            if terminal || (part < 2 && closed_outer) {
                return Err(Failure::Rejected);
            }
            if part == 2 && token.text == ";" && delimiters.length == 0 {
                terminal = true;
                continue;
            }
            if tokens == 0
                && !match part {
                    0 => token.text == "<",
                    1 => token.text == "(",
                    _ => token.text == ":",
                }
            {
                return Err(Failure::Rejected);
            }
            if token.kind == Kind::Punctuation {
                delimiters.observe(token.text)?;
            }
            tokens += 1;
            closed_outer = part < 2 && delimiters.length == 0;
            output.put(&[token.kind as u8])?;
            output.put_length(token.text.len())?;
            output.put(token.text.as_bytes())?;
        }
        if delimiters.length != 0
            || (part == 0 && tokens != 0 && tokens < 3)
            || (part == 1 && (tokens < 2 || !closed_outer))
            || (part == 2 && tokens == 1)
        {
            return Err(Failure::Rejected);
        }
        let encoded_length = output.length - content_start;
        if let Some(bytes) = &mut output.bytes {
            bytes[length_offset..length_offset + 8].copy_from_slice(
                &u64::try_from(encoded_length)
                    .map_err(|_| Failure::Rejected)?
                    .to_be_bytes(),
            );
        }
    }
    Ok(())
}

fn exact_keyword_prefix(text: &str, keyword: &str, work: &mut Work<'_>) -> Result<bool, Failure> {
    let mut offset = 0;
    let first = next_token(text, &mut offset, work)?;
    let mut exact =
        first.is_some_and(|token| token.kind == Kind::Identifier && token.text == keyword);
    let mut delimiters = Delimiters::new();
    if let Some(token) = first.filter(|token| token.kind == Kind::Punctuation) {
        delimiters.observe(token.text)?;
    }
    while let Some(token) = next_token(text, &mut offset, work)? {
        exact = false;
        if token.kind == Kind::Punctuation {
            delimiters.observe(token.text)?;
        }
    }
    if delimiters.length != 0 {
        return Err(Failure::Rejected);
    }
    Ok(exact)
}

fn whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\n' | '\u{000b}' | '\u{000c}' | '\r' | ' ' | '\u{00a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

fn skip_trivia(text: &str, offset: &mut usize, work: &mut Work<'_>) -> Result<(), Failure> {
    loop {
        work.tick()?;
        let rest = &text[*offset..];
        if let Some(ch) = rest.chars().next().filter(|ch| whitespace(*ch)) {
            *offset += ch.len_utf8();
        } else if rest.starts_with("//") {
            *offset += 2;
            while let Some(ch) = text[*offset..].chars().next() {
                work.tick()?;
                if matches!(ch, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
                    break;
                }
                *offset += ch.len_utf8();
            }
        } else if rest.starts_with("/*") {
            *offset += 2;
            loop {
                work.tick()?;
                if text[*offset..].starts_with("*/") {
                    *offset += 2;
                    break;
                }
                let ch = text[*offset..].chars().next().ok_or(Failure::Rejected)?;
                *offset += ch.len_utf8();
            }
        } else {
            return Ok(());
        }
    }
}

fn identifier_character(ch: char, first: bool) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphabetic()
            || matches!(ch, '_' | '$')
            || (!first && ch.is_ascii_digit());
    }
    let mut bytes = [0u8; 5];
    let start = usize::from(!first);
    if start == 1 {
        bytes[0] = b'a';
    }
    let length = ch.encode_utf8(&mut bytes[start..]).len() + start;
    canonical_ecmascript_identifier(std::str::from_utf8(&bytes[..length]).unwrap(), length)
        .is_some()
}

fn identifier_escape(text: &str, offset: &mut usize, work: &mut Work<'_>) -> Result<char, Failure> {
    let bytes = text.as_bytes();
    if bytes.get(*offset..*offset + 2) != Some(b"\\u") {
        return Err(Failure::Rejected);
    }
    *offset += 2;
    let braced = bytes.get(*offset) == Some(&b'{');
    if braced {
        *offset += 1;
    }
    let mut value = 0u32;
    let mut digits = 0;
    loop {
        work.tick()?;
        if !braced && digits == 4 {
            break;
        }
        let ch = *bytes.get(*offset).ok_or(Failure::Rejected)?;
        if braced && ch == b'}' {
            *offset += 1;
            break;
        }
        let digit = char::from(ch).to_digit(16).ok_or(Failure::Rejected)?;
        value = value
            .checked_mul(16)
            .and_then(|n| n.checked_add(digit))
            .ok_or(Failure::Rejected)?;
        digits += 1;
        *offset += 1;
    }
    if digits == 0 {
        return Err(Failure::Rejected);
    }
    char::from_u32(value).ok_or(Failure::Rejected)
}

fn identifier_end(text: &str, offset: &mut usize, work: &mut Work<'_>) -> Result<(), Failure> {
    let mut first = true;
    loop {
        work.tick()?;
        let Some(ch) = text[*offset..].chars().next() else {
            break;
        };
        if ch == '\\' {
            let decoded = identifier_escape(text, offset, work)?;
            if !identifier_character(decoded, first) {
                return Err(Failure::Rejected);
            }
        } else if identifier_character(ch, first) {
            *offset += ch.len_utf8();
        } else {
            break;
        }
        first = false;
    }
    if first {
        return Err(Failure::Rejected);
    }
    Ok(())
}

fn digits(
    text: &str,
    offset: &mut usize,
    radix: u32,
    work: &mut Work<'_>,
) -> Result<usize, Failure> {
    let mut count = 0;
    let mut separator = false;
    while let Some(byte) = text.as_bytes().get(*offset).copied() {
        work.tick()?;
        if char::from(byte).is_digit(radix) {
            count += 1;
            separator = false;
        } else if byte == b'_' && count != 0 && !separator {
            separator = true;
        } else {
            break;
        }
        *offset += 1;
    }
    if separator {
        return Err(Failure::Rejected);
    }
    Ok(count)
}

fn number_end(text: &str, offset: &mut usize, work: &mut Work<'_>) -> Result<(), Failure> {
    let mut integral = true;
    let mut prefixed = false;
    for (prefixes, radix) in [(["0x", "0X"], 16), (["0o", "0O"], 8), (["0b", "0B"], 2)] {
        if prefixes
            .iter()
            .any(|prefix| text[*offset..].starts_with(prefix))
        {
            *offset += 2;
            if digits(text, offset, radix, work)? == 0 {
                return Err(Failure::Rejected);
            }
            prefixed = true;
            break;
        }
    }
    if !prefixed {
        let whole = digits(text, offset, 10, work)?;
        let mut fraction = 0;
        if text.as_bytes().get(*offset) == Some(&b'.') {
            integral = false;
            *offset += 1;
            fraction = digits(text, offset, 10, work)?;
        }
        if whole + fraction == 0 {
            return Err(Failure::Rejected);
        }
        if matches!(text.as_bytes().get(*offset), Some(b'e' | b'E')) {
            integral = false;
            *offset += 1;
            if matches!(text.as_bytes().get(*offset), Some(b'+' | b'-')) {
                *offset += 1;
            }
            if digits(text, offset, 10, work)? == 0 {
                return Err(Failure::Rejected);
            }
        }
    }
    if integral && text.as_bytes().get(*offset) == Some(&b'n') {
        *offset += 1;
    }
    if text[*offset..]
        .chars()
        .next()
        .is_some_and(|ch| identifier_character(ch, true) || ch == '\\' || ch.is_ascii_digit())
    {
        return Err(Failure::Rejected);
    }
    Ok(())
}

fn quoted_end(text: &str, offset: &mut usize, work: &mut Work<'_>) -> Result<(), Failure> {
    let quote = text.as_bytes()[*offset];
    *offset += 1;
    loop {
        work.tick()?;
        let ch = text[*offset..].chars().next().ok_or(Failure::Rejected)?;
        *offset += ch.len_utf8();
        if ch == char::from(quote) {
            return Ok(());
        }
        if matches!(ch, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
            return Err(Failure::Rejected);
        }
        if ch == '\\' {
            literal_escape(text, offset, work)?;
        }
    }
}

fn literal_escape(text: &str, offset: &mut usize, work: &mut Work<'_>) -> Result<(), Failure> {
    let escaped = text[*offset..].chars().next().ok_or(Failure::Rejected)?;
    *offset += escaped.len_utf8();
    if escaped == '\r' && text.as_bytes().get(*offset) == Some(&b'\n') {
        *offset += 1;
    }
    if matches!(escaped, '1'..='9')
        || (escaped == '0' && text.as_bytes().get(*offset).is_some_and(u8::is_ascii_digit))
    {
        return Err(Failure::Rejected);
    }
    if !matches!(escaped, 'u' | 'x') {
        return Ok(());
    }
    let braced = escaped == 'u' && text.as_bytes().get(*offset) == Some(&b'{');
    if braced {
        *offset += 1;
    }
    let expected = if escaped == 'x' { 2 } else { 4 };
    let mut count = 0;
    let mut value = 0u32;
    loop {
        work.tick()?;
        if !braced && count == expected {
            break;
        }
        let byte = *text.as_bytes().get(*offset).ok_or(Failure::Rejected)?;
        if braced && byte == b'}' {
            *offset += 1;
            break;
        }
        let digit = char::from(byte).to_digit(16).ok_or(Failure::Rejected)?;
        value = value
            .checked_mul(16)
            .and_then(|n| n.checked_add(digit))
            .ok_or(Failure::Rejected)?;
        count += 1;
        *offset += 1;
    }
    if count == 0 || (braced && value > 0x10ffff) {
        return Err(Failure::Rejected);
    }
    Ok(())
}

fn template_end(text: &str, offset: &mut usize, work: &mut Work<'_>) -> Result<(), Failure> {
    let mut stack = Delimiters::new();
    stack.push(b'`')?;
    *offset += 1;
    loop {
        work.tick()?;
        if stack.closers[stack.length - 1] == b'`' {
            let ch = text[*offset..].chars().next().ok_or(Failure::Rejected)?;
            *offset += ch.len_utf8();
            match ch {
                '\\' => {
                    literal_escape(text, offset, work)?;
                }
                '`' => {
                    stack.close(b'`')?;
                    if stack.length == 0 {
                        return Ok(());
                    }
                }
                '$' if text.as_bytes().get(*offset) == Some(&b'{') => {
                    *offset += 1;
                    stack.push(b'$')?;
                }
                _ => {}
            }
        } else {
            skip_trivia(text, offset, work)?;
            match text
                .as_bytes()
                .get(*offset)
                .copied()
                .ok_or(Failure::Rejected)?
            {
                b'`' => {
                    *offset += 1;
                    stack.push(b'`')?;
                }
                b'\'' | b'"' => quoted_end(text, offset, work)?,
                b'}' if stack.closers[stack.length - 1] == b'$' => {
                    *offset += 1;
                    stack.close(b'$')?;
                }
                _ => {
                    let token = atom(text, offset, work)?;
                    if token.kind == Kind::Punctuation {
                        stack.observe(token.text)?;
                    }
                }
            }
        }
    }
}

fn atom<'a>(text: &'a str, offset: &mut usize, work: &mut Work<'_>) -> Result<Token<'a>, Failure> {
    work.tick()?;
    let start = *offset;
    let ch = text[start..].chars().next().ok_or(Failure::Rejected)?;
    let kind = if identifier_character(ch, true) || ch == '\\' {
        identifier_end(text, offset, work)?;
        Kind::Identifier
    } else if ch.is_ascii_digit()
        || (ch == '.'
            && text
                .as_bytes()
                .get(start + 1)
                .is_some_and(u8::is_ascii_digit))
    {
        number_end(text, offset, work)?;
        Kind::Number
    } else {
        // Type argument parsing splits adjacent angle closers and a following
        // default '='; expression shifts are outside the certified header input.
        const MULTI: &[&str] = &[
            "===", "!==", "**=", "&&=", "||=", "??=", "...", "=>", "==", "!=", "<=", "++", "--",
            "**", "&&", "||", "??", "?.", "+=", "-=", "*=", "%=", "&=", "|=", "^=",
        ];
        if let Some(token) = MULTI
            .iter()
            .find(|token| text[start..].starts_with(**token))
        {
            *offset += token.len();
        } else if ch.is_ascii() && "()[]{}<>:;,.?=|&!~+-*%^".contains(ch) {
            *offset += 1;
        } else {
            return Err(Failure::Rejected);
        }
        Kind::Punctuation
    };
    Ok(Token {
        kind,
        text: &text[start..*offset],
    })
}

fn next_token<'a>(
    text: &'a str,
    offset: &mut usize,
    work: &mut Work<'_>,
) -> Result<Option<Token<'a>>, Failure> {
    skip_trivia(text, offset, work)?;
    let Some(byte) = text.as_bytes().get(*offset).copied() else {
        return Ok(None);
    };
    let start = *offset;
    let token = match byte {
        b'\'' | b'"' => {
            quoted_end(text, offset, work)?;
            Token {
                kind: Kind::Quoted,
                text: &text[start..*offset],
            }
        }
        b'`' => {
            template_end(text, offset, work)?;
            Token {
                kind: Kind::Template,
                text: &text[start..*offset],
            }
        }
        _ => atom(text, offset, work)?,
    };
    Ok(Some(token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_cancel::CancellationReason;

    fn key(generic: &str, formals: &str, tail: &str) -> Vec<u8> {
        typescript_overload_discriminator(generic, formals, tail, 16_384, &Cancellation::new())
            .unwrap()
            .expect("supported written header")
    }

    #[test]
    fn overload_trivia_and_terminal_semicolon_do_not_change_tokens() {
        let expected = key(
            "<T extends Box<Array<string>>>",
            "(value: T, next?: (x: T) => T)",
            ": Result<T>;",
        );
        assert_eq!(
            expected,
            key(
                " /*before*/ < T /*bound*/ extends Box < Array < string > > > ",
                "( value : T , next ? : ( x : T ) => T )",
                " : Result < T > /*tail*/ ; //done"
            )
        );
        assert_eq!(
            expected,
            key(
                "<T extends Box<Array<string>>>",
                "(value: T, next?: (x: T) => T)",
                ": Result<T>"
            )
        );
        assert_eq!(key("", "()", ";"), key("/*empty*/", "( )", ""));
        assert_eq!(
            key("<T extends Box<string>=Box<string>>", "(x:T)", ":T"),
            key(
                "< T extends Box < string > = Box < string > >",
                "( x : T )",
                ": T"
            )
        );
        assert_eq!(
            key("<T extends Box<<U>(x:U)=>U>>", "(x:T)", ":T"),
            key("<T extends Box< <U>(x:U)=>U > >", "(x:T)", ":T")
        );
    }

    #[test]
    fn overload_parts_token_boundaries_and_written_literals_remain_distinct() {
        for (left, right) in [
            (
                ("<T extends A>", "(x: T)", ": A"),
                ("<T extends B>", "(x: T)", ": A"),
            ),
            (("", "(x: A)", ": A"), ("", "(x: A)", ": B")),
            (("", "(x: A)", ": 'a b'"), ("", "(x: A)", ": 'ab'")),
            (("", "(x: A)", ": `a b`"), ("", "(x: A)", ": `ab`")),
            (("", "(x: A)", r#": "a\u0020b""#), ("", "(x: A)", ": 'a b'")),
            (("", "(x: A)", ": keyof T"), ("", "(x: A)", ": keyofT")),
            (("<T>", "(x: A)", ": T"), ("<U>", "(x: A)", ": U")),
        ] {
            assert_ne!(key(left.0, left.1, left.2), key(right.0, right.1, right.2));
        }
        assert_eq!(key("<T>", "(x: T)", ": T"), key("<T>", "(x: T)", ": T"));
    }

    #[test]
    fn nested_types_templates_and_utf8_remain_bounded_written_evidence() {
        let generic = "<T extends { clé: 'λ // /*'; nested: [Box<T>, { x?: 1n }] }>";
        let formals = "(clé: T, map: { [K in keyof T as `x${K & string}`]?: T[K] })";
        let tail = ": `prefix ${T extends { x: '}' } ? `nested ${'λ'}` : ' /* raw */ '} suffix`;";
        let identity = key(generic, formals, tail);
        assert_eq!(identity, key(generic, formals, tail));
        assert_ne!(
            identity,
            key(generic, formals, &tail.replace(" suffix", "suffix"))
        );
        assert!(key("<T = 0xFF>", "(x: 1_000 | .5 | 1e+2)", ": 0b10").starts_with(OVERLOAD_DOMAIN));
        assert_eq!(
            key("", "(λ: string)", ": λ"),
            key("\u{feff}", "( λ : string )", ": λ")
        );
    }

    #[test]
    fn malformed_and_unsupported_headers_refuse_instead_of_using_formals_only() {
        for (generic, formals, tail) in [
            ("<>", "()", ": X"),
            ("<T", "()", ": X"),
            ("", "x: X", ": X"),
            ("", "([)]", ": X"),
            ("", "() extra", ": X"),
            ("", "()", ":"),
            ("", "()", ": X;;"),
            ("", "()", ": X; Y"),
            ("", "()", ": /regex/"),
            ("", "()", ": 'unterminated"),
            ("", "()", ": `unterminated ${T}"),
            ("", "()", ": `bad ${([)]}`"),
            ("", "()", ": X /*unterminated"),
            ("", "()", ": 1__0"),
            ("", "()", ": 0xG"),
            ("", "()", ": X\u{0085}Y"),
            ("", "()", ": \\uD800"),
            ("", "()", ": 'a\nb'"),
            ("", "()", r#": "\u{ZZ}""#),
            ("", "()", r": `\xQQ`"),
        ] {
            assert!(
                typescript_overload_discriminator(
                    generic,
                    formals,
                    tail,
                    16_384,
                    &Cancellation::new()
                )
                .unwrap()
                .is_none(),
                "{generic:?} {formals:?} {tail:?}"
            );
        }
        let deep = format!(
            ": {}X{}",
            "[".repeat(MAX_NESTING + 1),
            "]".repeat(MAX_NESTING + 1)
        );
        assert!(
            typescript_overload_discriminator("", "()", &deep, 16_384, &Cancellation::new())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn overload_output_input_and_cancellation_limits_are_exact() {
        let expected = key("<T>", "(x: T)", ": T");
        for (maximum, present) in [(expected.len(), true), (expected.len() - 1, false)] {
            assert_eq!(
                typescript_overload_discriminator(
                    "<T>",
                    "(x: T)",
                    ": T",
                    maximum,
                    &Cancellation::new()
                )
                .unwrap()
                .is_some(),
                present
            );
        }
        let spaces = " ".repeat(expected.len());
        assert!(
            typescript_overload_discriminator(
                &spaces,
                "()",
                "",
                spaces.len(),
                &Cancellation::new()
            )
            .unwrap()
            .is_none()
        );
        let cancelled = Cancellation::new();
        assert!(cancelled.cancel(CancellationReason::ClientRequest));
        assert!(matches!(
            typescript_overload_discriminator("", "()", ": X", 16_384, &cancelled),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        ));
    }

    #[test]
    fn bodyless_function_prefix_accepts_only_optional_async_before_function() {
        let cancellation = Cancellation::new();
        for prefix in [
            "function",
            "async function",
            " /*before*/ async /*modifier*/ function /*name follows*/ ",
            "async // modifier\n function",
        ] {
            assert_eq!(
                typescript_function_signature_prefix(prefix, 1024, &cancellation).unwrap(),
                Some(true),
                "{prefix:?}"
            );
        }
        for prefix in [
            "async",
            "async async function",
            "async function moved",
            "function async",
            "async function <T>",
            "declare function",
            "function *",
        ] {
            assert_eq!(
                typescript_function_signature_prefix(prefix, 1024, &cancellation).unwrap(),
                Some(false),
                "{prefix:?}"
            );
        }
        let prefix = "async function";
        assert_eq!(
            typescript_function_signature_prefix(prefix, prefix.len(), &cancellation).unwrap(),
            Some(true)
        );
        assert_eq!(
            typescript_function_signature_prefix(prefix, prefix.len() - 1, &cancellation).unwrap(),
            None
        );
        assert_eq!(
            typescript_function_signature_prefix("async /*unterminated", 1024, &cancellation)
                .unwrap(),
            None
        );
    }

    #[test]
    fn static_role_requires_its_exact_keyword_and_preserves_formal_payload() {
        let cancellation = Cancellation::new();
        for prefix in ["static", " static /* modifier */ ", "/*a*/static//b\n"] {
            assert_eq!(
                typescript_static_method_prefix(prefix, 1024, &cancellation).unwrap(),
                Some(true)
            );
        }
        for prefix in [
            "",
            "async",
            "public static",
            "get",
            "staticName",
            "static ()",
        ] {
            assert_eq!(
                typescript_static_method_prefix(prefix, 1024, &cancellation).unwrap(),
                Some(false)
            );
        }
        assert_eq!(
            typescript_static_method_prefix("static /*", 1024, &cancellation).unwrap(),
            None
        );
        assert_eq!(
            typescript_static_method_prefix("static (", 1024, &cancellation).unwrap(),
            None
        );
        assert_eq!(
            typescript_static_method_prefix("static", 5, &cancellation).unwrap(),
            None
        );
        let expected =
            typescript_static_method_discriminator("static", "(x:'a b')", 1024, &cancellation)
                .unwrap()
                .unwrap();
        assert!(expected.starts_with(STATIC_DOMAIN));
        assert!(expected.ends_with(b"(x:'a b')"));
        assert_eq!(
            Some(expected.clone()),
            typescript_static_method_discriminator(
                " /*a*/ static /*b*/ ",
                "(x:'a b')",
                1024,
                &cancellation
            )
            .unwrap()
        );
        assert_ne!(
            Some(expected.clone()),
            typescript_static_method_discriminator("static", "(x:'ab')", 1024, &cancellation)
                .unwrap()
        );
        assert_ne!(expected, key("", "(x:'a b')", ""));
        assert!(
            typescript_static_method_discriminator(
                "static",
                "(x:'a b')",
                expected.len(),
                &cancellation
            )
            .unwrap()
            .is_some()
        );
        assert!(
            typescript_static_method_discriminator(
                "static",
                "(x:'a b')",
                expected.len() - 1,
                &cancellation
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            typescript_function_signature_prefix(
                "function /* own name follows */ ",
                1024,
                &cancellation
            )
            .unwrap(),
            Some(true)
        );
        assert_eq!(
            typescript_function_signature_prefix("function moved <", 1024, &cancellation).unwrap(),
            None
        );
        assert_eq!(
            typescript_function_signature_prefix("function moved", 1024, &cancellation).unwrap(),
            Some(false)
        );
        assert_eq!(
            typescript_function_signature_prefix("async function", 1024, &cancellation).unwrap(),
            Some(true)
        );
        let cancelled = Cancellation::new();
        assert!(cancelled.cancel(CancellationReason::ClientRequest));
        assert!(matches!(
            typescript_static_method_prefix("static", 1024, &cancelled),
            Err(AdapterError::Cancelled { .. })
        ));
        assert!(matches!(
            typescript_static_method_discriminator("static", "()", 1024, &cancelled),
            Err(AdapterError::Cancelled { .. })
        ));
        assert!(matches!(
            typescript_function_signature_prefix("function", 1024, &cancelled),
            Err(AdapterError::Cancelled { .. })
        ));
    }
}
