//! Admit configured Class construction observations against exact request bytes.
//! The wire establishes source and Program custody. Only the later native join
//! can establish that a current unresolved CallSite should gain a Calls edge.

use super::aliased_imports::{named_identifier, project_source, validate_selected_module};
use super::*;

const MAX_WITNESSES: usize = 4096;
type ImportSite<'a> = (&'a str, usize, usize, usize, usize);
pub(super) type WrittenBindings = BTreeMap<(usize, usize), Option<TypeScriptProgramRange>>;

fn witnesses(
    program: &TypeScriptCapturedProgram,
) -> &[TypeScriptProgramDirectImportedClassConstruction] {
    program
        .direct_imported_class_constructions
        .as_deref()
        .unwrap_or_default()
}

pub(super) fn check_count(
    programs: &[TypeScriptCapturedProgram],
) -> Result<(), TypeScriptProgramError> {
    let total = programs.iter().try_fold(0_usize, |count, program| {
        count
            .checked_add(witnesses(program).len())
            .ok_or(TypeScriptProgramError::Limit)
    })?;
    if total > MAX_WITNESSES {
        return Err(TypeScriptProgramError::Limit);
    }
    Ok(())
}

pub(super) fn validate_agreement(
    programs: &[TypeScriptCapturedProgram],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut votes = BTreeMap::new();
    let mut applicable = BTreeMap::<&str, usize>::new();
    for program in programs {
        for witness in witnesses(program) {
            cancellation.check()?;
            let source = witness.source.as_str();
            applicable.entry(source).or_default();
            let (prior, total) = votes
                .entry((source, witness.callee.start))
                .or_insert((witness, 0_usize));
            if *prior != witness {
                return Err(TypeScriptProgramError::Identity);
            }
            *total += 1;
        }
    }
    if votes.is_empty() {
        return Ok(());
    }
    // A Program still votes by omission when it contains the source but has a
    // missing configuration, an empty section, or a different selected Class.
    for program in programs {
        for member in &program.source_files {
            cancellation.check()?;
            if member.origin == TypeScriptProgramOrigin::Project
                && let Some(total) = applicable.get_mut(member.path.as_str())
            {
                *total += 1;
            }
        }
    }
    if votes
        .into_iter()
        .any(|((source, _), (_, votes))| applicable.get(source) != Some(&votes))
    {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}

pub(super) fn validate_program(
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let witnesses = witnesses(program);
    if witnesses.is_empty() {
        return Ok(());
    }
    if witnesses.len() > MAX_WITNESSES {
        return Err(TypeScriptProgramError::Limit);
    }
    if program
        .configuration_diagnostics
        .as_ref()
        .is_none_or(|diagnostics| {
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.category == "error")
        })
    {
        return Err(TypeScriptProgramError::Source);
    }
    let configuration = lookups
        .get(
            program.lookup_start
                ..program
                    .configuration_lookup_end
                    .ok_or(TypeScriptProgramError::Lookup)?,
        )
        .ok_or(TypeScriptProgramError::Lookup)?;
    for lookup in configuration {
        cancellation.check()?;
        if lookup.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Err(TypeScriptProgramError::Lookup);
        }
    }
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    let mut needed = BTreeSet::new();
    for witness in witnesses {
        cancellation.check()?;
        if witness.reexports.len() > 12 {
            return Err(TypeScriptProgramError::Limit);
        }
        needed.insert(import_site(witness));
        for hop in &witness.reexports {
            needed.insert(explicit_interface_reexports::import_key(
                &hop.path,
                hop.statement,
                hop.module_literal,
            ));
        }
    }
    let mut imports = BTreeMap::new();
    for import in &program.imports {
        cancellation.check()?;
        let key = (
            import.importer.as_str(),
            import.statement_start,
            import.statement_end,
            import.literal_start,
            import.literal_end,
        );
        if needed.contains(&key) && imports.insert(key, import).is_some() {
            return Err(TypeScriptProgramError::Identity);
        }
    }
    let mut prior_statement = BTreeMap::new();
    for &(source, start, end, _, _) in &needed {
        cancellation.check()?;
        if prior_statement
            .insert(source, end)
            .is_some_and(|earlier| earlier > start)
        {
            return Err(TypeScriptProgramError::Source);
        }
    }
    let mut parsed = BTreeMap::<ImportSite<'_>, WrittenBindings>::new();
    let mut checked_lookups = BTreeSet::new();
    let mut parsed_reexports = BTreeMap::<ImportSite<'_>, WrittenBindings>::new();
    let mut previous: Option<(&str, usize)> = None;
    for witness in witnesses {
        cancellation.check()?;
        let source = witness.source.as_str();
        let provider = witness.target.path.as_str();
        if previous.is_some_and(|(path, end)| {
            if path == source {
                end > witness.callee.start
            } else {
                package_context::js_compare(path, source).is_gt()
            }
        }) {
            return Err(TypeScriptProgramError::Identity);
        }
        previous = Some((source, witness.callee.end));
        if !runtime_typescript(source) || !runtime_typescript(provider) {
            return Err(TypeScriptProgramError::Source);
        }
        let consumer_text = project_source(source, inventory, members, &reads)?;
        let provider_text = project_source(provider, inventory, members, &reads)?;
        let import = imports
            .get(&import_site(witness))
            .ok_or(TypeScriptProgramError::Source)?;
        let first = witness
            .reexports
            .first()
            .map_or(provider, |hop| hop.path.as_str());
        if import.compiler_import != Some(true)
            || import.side_effect_only != Some(false)
            || import.target.as_deref() != Some(first)
            || !matches!(import.symbol_declaration_files.as_slice(), [path] if path == first)
        {
            return Err(TypeScriptProgramError::Source);
        }
        if checked_lookups.insert((import.lookup_start, import.lookup_end)) {
            validate_selected_module(import, lookups, true, cancellation)?;
        }
        let written = match parsed.entry(import_site(witness)) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(written_bindings(
                &witness.import,
                consumer_text,
                &import.literal,
                cancellation,
            )?),
        };
        let local = witness.import.local;
        if written.get(&(local.start, local.end)) != Some(&witness.import.imported)
            || umd_identifier(local, consumer_text)?
                != validate_written_construction(
                    witness.construction,
                    witness.callee,
                    consumer_text,
                    cancellation,
                )?
        {
            return Err(TypeScriptProgramError::Source);
        }
        let mut exported = witness.import.imported.map_or(Ok("default"), |imported| {
            umd_identifier(imported, consumer_text)
        })?;
        let mut visited = BTreeSet::from([source, provider]);
        for (index, hop) in witness.reexports.iter().enumerate() {
            cancellation.check()?;
            if !runtime_typescript(&hop.path) || !visited.insert(&hop.path) {
                return Err(TypeScriptProgramError::Source);
            }
            let physical = project_source(&hop.path, inventory, members, &reads)?;
            let key = explicit_interface_reexports::import_key(
                &hop.path,
                hop.statement,
                hop.module_literal,
            );
            let onward = imports.get(&key).ok_or(TypeScriptProgramError::Source)?;
            let next = witness
                .reexports
                .get(index + 1)
                .map_or(provider, |n| n.path.as_str());
            if onward.compiler_import != Some(true)
                || onward.target.as_deref() != Some(next)
                || !matches!(onward.symbol_declaration_files.as_slice(),[path] if path==next)
                || hop.public.end > hop.statement.end
                || hop.public.start < hop.statement.start
                || umd_identifier(hop.public, physical)? != exported
            {
                return Err(TypeScriptProgramError::Source);
            }
            if checked_lookups.insert((onward.lookup_start, onward.lookup_end)) {
                validate_selected_module(onward, lookups, true, cancellation)?;
            }
            let written = match parsed_reexports.entry(key) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(explicit_interface_reexports::written_reexports(
                        hop,
                        physical,
                        &onward.literal,
                        cancellation,
                    )?)
                }
            };
            if written.get(&(hop.public.start, hop.public.end)) != Some(&Some(hop.remote)) {
                return Err(TypeScriptProgramError::Source);
            }
            exported = umd_identifier(hop.remote, physical)?;
        }
        validate_target(&witness.target, exported, provider_text, cancellation)?;
    }
    Ok(())
}

fn import_site(witness: &TypeScriptProgramDirectImportedClassConstruction) -> ImportSite<'_> {
    let import = &witness.import;
    (
        &witness.source,
        import.statement.start,
        import.statement.end,
        import.module_literal.start,
        import.module_literal.end,
    )
}

pub(super) fn runtime_typescript(path: &str) -> bool {
    let Some((_, extension)) = path.rsplit_once('.') else {
        return false;
    };
    matches!(extension, "ts" | "tsx" | "cts" | "mts")
        && ![".d.ts", ".d.cts", ".d.mts"]
            .iter()
            .any(|suffix| path.ends_with(suffix))
}

pub(super) fn validate_written_construction<'a>(
    construction: TypeScriptProgramRange,
    callee: TypeScriptProgramRange,
    text: &'a str,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    source_range(construction, text)?;
    if !contains_range(construction, callee) || construction.start >= callee.start {
        return Err(TypeScriptProgramError::Source);
    }
    let name = umd_identifier(callee, text)?;
    let prefix = text
        .get(construction.start..callee.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let suffix = text
        .get(callee.end..construction.end)
        .ok_or(TypeScriptProgramError::Source)?;
    let suffix = umd_trivia(suffix, cancellation)?;
    if !keyword_trivia(prefix, "new", cancellation)?.is_empty()
        || !(suffix.is_empty()
            || (suffix.starts_with('(') && suffix.ends_with(')'))
            || (suffix.starts_with('<') && suffix.ends_with([')', '>'])))
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(name)
}

fn validate_target(
    target: &TypeScriptProgramDirectClassTarget,
    exported: &str,
    text: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let declaration = source_range(target.declaration, text)?;
    let name = umd_identifier(target.name, text)?;
    source_range(target.constructor, text)?;
    let body = source_range(target.body, text)?;
    if !contains_range(target.declaration, target.name)
        || !contains_range(target.declaration, target.constructor)
        || !contains_range(target.constructor, target.body)
        || target.name.end >= target.constructor.start
        || target.constructor.start >= target.body.start
        || target.constructor.end != target.body.end
        || target.body.end >= target.declaration.end
        || !declaration.ends_with('}')
        || !body.starts_with('{')
        || !body.ends_with('}')
    {
        return Err(TypeScriptProgramError::Source);
    }
    let class_head = text
        .get(target.declaration.start..target.name.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let class_tail = text
        .get(target.name.end..target.constructor.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let class_head = keyword_trivia(class_head, "export", cancellation)?;
    let class_head = if exported == "default" {
        keyword_trivia(class_head, "default", cancellation)?
    } else if name == exported {
        class_head
    } else {
        return Err(TypeScriptProgramError::Source);
    };
    let tail = umd_trivia(class_tail, cancellation)?;
    if !keyword_trivia(class_head, "class", cancellation)?.is_empty()
        || !(tail.len() != class_tail.len() || tail.starts_with(['{', '<']))
    {
        return Err(TypeScriptProgramError::Source);
    }
    let head = text
        .get(target.constructor.start..target.body.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let mut head = head;
    for keyword in ["public", "private", "protected"] {
        if head.starts_with(keyword) {
            head = keyword_trivia(head, keyword, cancellation)?;
            break;
        }
    }
    let parameters = constructor_parameters(head, cancellation)?;
    if !umd_trivia(parameters, cancellation)?.starts_with('(') {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

fn constructor_parameters<'a>(
    head: &'a str,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    if let Some(parameters) = head.strip_prefix("constructor") {
        return Ok(parameters);
    }
    // TypeScript 4.9 recognizes a string spelling of the special Constructor
    // node, including escapes in that string.
    let quote = head
        .as_bytes()
        .first()
        .copied()
        .filter(|quote| matches!(*quote, b'\'' | b'"'))
        .ok_or(TypeScriptProgramError::Source)?;
    let mut escaped = false;
    for (index, byte) in head.bytes().enumerate().skip(1) {
        if index % 1024 == 0 {
            cancellation.check()?;
        }
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == quote {
            let (literal, parameters) = head.split_at(index + 1);
            let value =
                rootlight_adapter_sdk::decode_ecmascript_string_literal(literal, cancellation)
                    .map_err(TypeScriptProgramError::Literal)?;
            return if value.as_deref() == Some("constructor") {
                Ok(parameters)
            } else {
                Err(TypeScriptProgramError::Source)
            };
        }
    }
    Err(TypeScriptProgramError::Source)
}

pub(super) fn written_bindings(
    import: &TypeScriptProgramDirectClassImport,
    text: &str,
    module: &str,
    cancellation: &Cancellation,
) -> Result<WrittenBindings, TypeScriptProgramError> {
    source_range(import.statement, text)?;
    let literal = source_range(import.module_literal, text)?;
    if !contains_range(import.statement, import.module_literal)
        || !literal
            .strip_prefix(['\'', '"'])
            .and_then(|value| value.strip_suffix(['\'', '"']))
            .is_some_and(|value| value == module)
    {
        return Err(TypeScriptProgramError::Source);
    }
    let head = text
        .get(import.statement.start..import.module_literal.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let tail = text
        .get(import.module_literal.end..import.statement.end)
        .ok_or(TypeScriptProgramError::Source)?;
    if !matches!(umd_trivia(tail, cancellation)?, "" | ";") {
        return Err(TypeScriptProgramError::Source);
    }
    let after_import = head
        .strip_prefix("import")
        .ok_or(TypeScriptProgramError::Source)?;
    let mut clause = umd_trivia(after_import, cancellation)?;
    if after_import.len() == clause.len() && !clause.starts_with('{') {
        return Err(TypeScriptProgramError::Source);
    }
    let mut result = BTreeMap::new();
    let mut remainder = clause;
    if !clause.starts_with('{') {
        let (_, local, rest) = token(clause, import.module_literal.start)?;
        result.insert((local.start, local.end), None);
        remainder = umd_trivia(rest, cancellation)?;
        if let Some(rest) = remainder.strip_prefix(',') {
            clause = umd_trivia(rest, cancellation)?;
            if let Some(namespace) = clause.strip_prefix('*') {
                let alias =
                    keyword_trivia(umd_trivia(namespace, cancellation)?, "as", cancellation)?;
                let (_, _, rest) = token(alias, import.module_literal.start)?;
                remainder = umd_trivia(rest, cancellation)?;
            } else if !clause.starts_with('{') {
                return Err(TypeScriptProgramError::Source);
            }
        }
    }
    if let Some(named) = clause.strip_prefix('{') {
        remainder = named_bindings(
            named,
            import.module_literal.start,
            &mut result,
            cancellation,
        )?;
    }
    let from = remainder
        .strip_prefix("from")
        .ok_or(TypeScriptProgramError::Source)?;
    if !umd_trivia(from, cancellation)?.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(result)
}

pub(super) fn named_bindings<'a>(
    mut text: &'a str,
    end: usize,
    result: &mut WrittenBindings,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    loop {
        text = umd_trivia(text, cancellation)?;
        if let Some(rest) = text.strip_prefix('}') {
            return umd_trivia(rest, cancellation);
        }
        let mut tokens = Vec::new();
        while !text.starts_with([',', '}']) {
            if tokens.len() == 4 {
                return Err(TypeScriptProgramError::Source);
            }
            let (name, span, rest) = token(text, end)?;
            tokens.push((name, span));
            text = umd_trivia(rest, cancellation)?;
        }
        let binding = match tokens.as_slice() {
            [(_, name)] => Some((*name, *name)),
            [(_, imported), ("as", _), (_, local)] => Some((*local, *imported)),
            [("type", _), (_, _)] | [("type", _), (_, _), ("as", _), (_, _)] => None,
            _ => return Err(TypeScriptProgramError::Source),
        };
        if let Some((local, imported)) = binding {
            result.insert((local.start, local.end), Some(imported));
        }
        if let Some(after_comma) = text.strip_prefix(',') {
            text = after_comma;
        }
    }
}

fn token(
    text: &str,
    end: usize,
) -> Result<(&str, TypeScriptProgramRange, &str), TypeScriptProgramError> {
    let (name, rest) = named_identifier(text)?;
    let start = end
        .checked_sub(text.len())
        .ok_or(TypeScriptProgramError::Source)?;
    let end = end
        .checked_sub(rest.len())
        .ok_or(TypeScriptProgramError::Source)?;
    Ok((name, TypeScriptProgramRange { start, end }, rest))
}
