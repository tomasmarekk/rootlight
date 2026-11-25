//! Check the written byte geometry independently of the compiler's binding claims.

use super::*;

type Wrapper = TypeScriptProgramDefaultFunctionWrapper;
const MAX_DELIMITERS: usize = 128;

pub(super) fn assignment(
    hop: &TypeScriptProgramDefaultFunctionHop,
    text: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    source_range(hop.assignment, text)?;
    let expression = source_range(hop.expression, text)?;
    if !contains_range(hop.assignment, hop.expression)
        || !contains_range(hop.expression, hop.operand)
        || umd_identifier(hop.operand, text)? != hop.name
    {
        return Err(TypeScriptProgramError::Source);
    }
    let head = between(text, hop.assignment.start, hop.expression.start)?;
    let after_export = keyword_trivia(head, "export", cancellation)?;
    let after_default = strip(after_export, "default")?;
    if !umd_trivia(after_default, cancellation)?.is_empty()
        || (after_default.is_empty() && !expression.starts_with(['(', '<']))
        || !matches!(
            umd_trivia(
                between(text, hop.expression.end, hop.assignment.end)?,
                cancellation
            )?,
            "" | ";"
        )
    {
        return Err(TypeScriptProgramError::Source);
    }
    let mut prefix = between(text, hop.expression.start, hop.operand.start)?;
    let mut suffix = between(text, hop.operand.end, hop.expression.end)?;
    for wrapper in &hop.wrappers {
        prefix = umd_trivia(prefix, cancellation)?;
        match wrapper {
            Wrapper::ParenthesizedExpression => prefix = strip(prefix, "(")?,
            Wrapper::TypeAssertionExpression => {
                let rest = delimited(prefix, '<', cancellation)?;
                let assertion = &prefix[1..prefix.len() - rest.len() - 1];
                if umd_trivia(assertion, cancellation)?.is_empty() {
                    return Err(TypeScriptProgramError::Source);
                }
                prefix = rest;
            }
            Wrapper::AsExpression | Wrapper::NonNullExpression | Wrapper::SatisfiesExpression => {}
        }
    }
    for wrapper in hop.wrappers.iter().rev() {
        suffix = umd_trivia(suffix, cancellation)?;
        suffix = match wrapper {
            Wrapper::ParenthesizedExpression => strip(suffix, ")")?,
            Wrapper::NonNullExpression => strip(suffix, "!")?,
            Wrapper::AsExpression => {
                scan_type(keyword_trivia(suffix, "as", cancellation)?, cancellation)?
            }
            Wrapper::SatisfiesExpression => scan_type(
                keyword_trivia(suffix, "satisfies", cancellation)?,
                cancellation,
            )?,
            Wrapper::TypeAssertionExpression => suffix,
        };
    }
    if !umd_trivia(prefix, cancellation)?.is_empty()
        || !umd_trivia(suffix, cancellation)?.is_empty()
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

pub(super) fn function(
    target: &TypeScriptProgramDefaultFunctionTarget,
    text: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    source_range(target.declaration, text)?;
    let body = source_range(target.body, text)?;
    if !contains_range(target.declaration, target.definition)
        || !contains_range(target.declaration, target.body)
        || target.definition.end > target.body.start
        || target.body.end != target.declaration.end
        || umd_identifier(target.definition, text)? != target.name
        || !body.ends_with('}')
    {
        return Err(TypeScriptProgramError::Source);
    }
    let mut head = between(text, target.declaration.start, target.definition.start)?;
    if head.starts_with("export") {
        head = keyword_trivia(head, "export", cancellation)?;
    }
    if !keyword_trivia(head, "function", cancellation)?.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }
    function_signature(
        between(text, target.definition.end, target.body.start)?,
        cancellation,
    )?;
    if !delimited(body, '{', cancellation)?.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

pub(in crate::typescript_program::validation) fn function_signature(
    signature: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut signature = umd_trivia(signature, cancellation)?;
    if signature.starts_with('<') {
        signature = umd_trivia(delimited(signature, '<', cancellation)?, cancellation)?;
    }
    let after_parameters = umd_trivia(delimited(signature, '(', cancellation)?, cancellation)?;
    if !after_parameters.is_empty() {
        let return_type = umd_trivia(strip(after_parameters, ":")?, cancellation)?;
        if !umd_trivia(scan_type(return_type, cancellation)?, cancellation)?.is_empty() {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}

pub(in crate::typescript_program::validation) fn after_type_arguments<'a>(
    tail: &'a str,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    let mut tail = umd_trivia(tail, cancellation)?;
    if tail.starts_with('<') {
        tail = umd_trivia(delimited(tail, '<', cancellation)?, cancellation)?;
    }
    Ok(tail)
}

pub(in crate::typescript_program::validation) fn direct_call_group(
    text: &str,
    opener: char,
    closer: char,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    cancellation.check()?;
    if !text.starts_with(opener) || !text.ends_with(closer) {
        return Err(TypeScriptProgramError::Source);
    }
    // Regex versus division and nested template interpolation belong to the
    // exact parser-owned interval required by the native call application.
    if !text.contains(['/', '\x60']) && !delimited(text, opener, cancellation)?.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

fn between(text: &str, start: usize, end: usize) -> Result<&str, TypeScriptProgramError> {
    text.get(start..end).ok_or(TypeScriptProgramError::Source)
}

fn strip<'a>(text: &'a str, token: &str) -> Result<&'a str, TypeScriptProgramError> {
    text.strip_prefix(token)
        .ok_or(TypeScriptProgramError::Source)
}

fn quoted<'a>(
    text: &'a str,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    let mut chars = text.char_indices();
    let (_, quote) = chars.next().ok_or(TypeScriptProgramError::Source)?;
    let mut escaped = false;
    for (index, ch) in chars {
        cancellation.check()?;
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return Ok(&text[index + ch.len_utf8()..]);
        }
    }
    Err(TypeScriptProgramError::Source)
}

fn closing(ch: char) -> Option<char> {
    match ch {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        '<' => Some('>'),
        _ => None,
    }
}

fn delimited<'a>(
    text: &'a str,
    opener: char,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    let mut rest = text
        .strip_prefix(opener)
        .ok_or(TypeScriptProgramError::Source)?;
    let outer_closer = closing(opener).ok_or(TypeScriptProgramError::Source)?;
    let mut stack = vec![outer_closer];
    while !stack.is_empty() {
        rest = umd_trivia(rest, cancellation)?;
        let ch = rest.chars().next().ok_or(TypeScriptProgramError::Source)?;
        if matches!(ch, '\'' | '"' | '\x60') {
            rest = quoted(rest, cancellation)?;
            continue;
        }
        if let Some(next) = rest.strip_prefix("=>") {
            rest = next;
            continue;
        }
        rest = &rest[ch.len_utf8()..];
        if stack.last() == Some(&ch) {
            stack.pop();
        } else if ch != '<' || outer_closer == '>' {
            if let Some(close) = closing(ch) {
                if stack.len() >= MAX_DELIMITERS {
                    return Err(TypeScriptProgramError::Limit);
                }
                stack.push(close);
            } else if matches!(ch, ')' | ']' | '}') {
                return Err(TypeScriptProgramError::Source);
            }
        }
    }
    Ok(rest)
}

fn scan_type<'a>(
    mut text: &'a str,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    let mut tokens = 0;
    let mut conditional = false;
    loop {
        text = umd_trivia(text, cancellation)?;
        let Some(ch) = text.chars().next() else {
            break;
        };
        if matches!(ch, ')' | '!') {
            break;
        }
        if let Some((name, rest)) = type_identifier(text) {
            if matches!(name, "as" | "satisfies") && tokens > 0 {
                break;
            }
            conditional |= name == "extends";
            text = rest;
        } else if closing(ch).is_some() {
            text = delimited(text, ch, cancellation)?;
        } else if matches!(ch, '\'' | '"' | '\x60') {
            text = quoted(text, cancellation)?;
        } else if let Some(rest) = text.strip_prefix("=>") {
            text = rest;
        } else if ch.is_ascii_digit()
            || matches!(ch, '.' | '|' | '&')
            || (conditional && matches!(ch, '?' | ':'))
        {
            text = &text[ch.len_utf8()..];
        } else {
            return Err(TypeScriptProgramError::Source);
        }
        tokens += 1;
    }
    if tokens == 0 {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(text)
}

fn type_identifier(text: &str) -> Option<(&str, &str)> {
    let boundary = text
        .find(|ch: char| ch.is_whitespace() || "()[]{}<>.!?=:,|&+/%'\"".contains(ch))
        .unwrap_or(text.len());
    let (name, rest) = text.split_at(boundary);
    rootlight_adapter_sdk::canonical_ecmascript_identifier(name, 256).map(|_| (name, rest))
}
