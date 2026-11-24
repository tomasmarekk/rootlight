//! Correlates Vue template witness ranges with the request and Program reads.

use super::*;

const MAX_VUE_TEMPLATE_WITNESSES: usize = 4096;
const MAX_VUE_TEMPLATE_SPAN_BYTES: usize = 64 * 1024;

pub(super) fn validate_witnesses(
    rows: &[TypeScriptProgramVueTemplateWitness],
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if rows.len() > MAX_VUE_TEMPLATE_WITNESSES {
        return Err(TypeScriptProgramError::Limit);
    }
    if rows.is_empty() {
        return Ok(());
    }
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    let project_source = |path: &str| {
        if !members.contains(path) {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(path)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project || source.file_id.is_none() {
            return Err(TypeScriptProgramError::Source);
        }
        if !reads.contains(path) {
            return Err(TypeScriptProgramError::Lookup);
        }
        Ok(source.text)
    };
    let mut callees = BTreeSet::new();
    let mut previous_literal: Option<(&str, usize)> = None;
    for row in rows {
        cancellation.check()?;
        let site = row.source.as_str();
        let text = project_source(site)?;
        if ![".ts", ".tsx", ".mts", ".cts"]
            .iter()
            .any(|ext| site.ends_with(ext))
            || [".d.ts", ".d.mts", ".d.cts"]
                .iter()
                .any(|ext| site.ends_with(ext))
        {
            return Err(TypeScriptProgramError::Source);
        }
        for range in [
            row.construction,
            row.callee,
            row.property,
            row.literal,
            row.interior,
        ] {
            vue_template_range(range, text)?;
        }
        let [entry, runtime, compiler] = [&row.entry, &row.runtime_installer, &row.compiler];
        if [
            entry.path.as_str(),
            runtime.path.as_str(),
            compiler.path.as_str(),
        ]
        .contains(&site)
            || entry.path == runtime.path
            || entry.path == compiler.path
            || runtime.path == compiler.path
        {
            return Err(TypeScriptProgramError::Identity);
        }
        for endpoint in [entry, runtime, compiler] {
            let written = vue_template_range(endpoint.span, project_source(&endpoint.path)?)?;
            if written.starts_with(char::is_whitespace) || written.ends_with(char::is_whitespace) {
                return Err(TypeScriptProgramError::Source);
            }
        }
        if !(row.construction.start < row.callee.start
            && row.callee.end < row.property.start
            && row.property.end < row.literal.start
            && row.literal.end < row.construction.end)
            || row.literal.start.checked_add(1) != Some(row.interior.start)
            || row.interior.end.checked_add(1) != Some(row.literal.end)
        {
            return Err(TypeScriptProgramError::Source);
        }
        let prefix = &text[row.construction.start..row.callee.start];
        let args = &text[row.callee.end..row.construction.end];
        let args = umd_trivia(args, cancellation)?;
        let Some(options) = args.strip_prefix('(') else {
            return Err(TypeScriptProgramError::Source);
        };
        let options = umd_trivia(options, cancellation)?;
        let Some(separator) =
            umd_trivia(&text[row.property.end..row.literal.start], cancellation)?.strip_prefix(':')
        else {
            return Err(TypeScriptProgramError::Source);
        };
        umd_identifier(row.callee, text)?;
        if !keyword_trivia(prefix, "new", cancellation)?.is_empty()
            || !options.starts_with('{')
            || !args.ends_with(')')
            || &text[row.property.start..row.property.end] != "template"
            || !umd_trivia(separator, cancellation)?.is_empty()
        {
            return Err(TypeScriptProgramError::Source);
        }
        if !callees.insert((site, row.callee.start)) {
            return Err(TypeScriptProgramError::Identity);
        }
        if let Some((previous_site, previous_end)) = previous_literal {
            let ordered = if previous_site == site {
                previous_end <= row.literal.start
            } else {
                previous_site.encode_utf16().lt(site.encode_utf16())
            };
            if !ordered {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        previous_literal = Some((site, row.literal.end));
        let literal = &text.as_bytes()[row.literal.start..row.literal.end];
        let quote = literal[0];
        if !matches!(quote, b'\'' | b'"') || literal.last() != Some(&quote) {
            return Err(TypeScriptProgramError::Source);
        }
        let mut next_check = 0;
        for (offset, character) in text[row.interior.start..row.interior.end].char_indices() {
            if offset >= next_check {
                cancellation.check()?;
                next_check = offset + 4096;
            }
            if character == char::from(quote)
                || matches!(
                    character,
                    '\\' | '\r' | '\n' | '\0' | '\u{2028}' | '\u{2029}'
                )
            {
                return Err(TypeScriptProgramError::Source);
            }
        }
    }
    Ok(())
}

fn vue_template_range(
    range: TypeScriptProgramRange,
    text: &str,
) -> Result<&str, TypeScriptProgramError> {
    let value = source_range(range, text)?;
    if value.len() > MAX_VUE_TEMPLATE_SPAN_BYTES {
        return Err(TypeScriptProgramError::Limit);
    }
    Ok(value)
}
