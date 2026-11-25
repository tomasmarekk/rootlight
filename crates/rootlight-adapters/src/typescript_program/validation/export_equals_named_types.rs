//! Validates source correlation for the named TypeAliases of a local export assignment.
//! Native immediate ownership and agreement across Programs are resolver work.

use super::*;

pub(super) const MAX_BINDINGS: usize = 4096;
const MAX_NAMES_PER_STATEMENT: usize = 64;

type Binding = TypeScriptProgramExportEqualsNamedTypeBinding;
type ImportSite<'a> = (&'a str, usize, usize, usize, usize);

fn site(row: &Binding) -> ImportSite<'_> {
    (
        row.importer.as_str(),
        row.statement.start,
        row.statement.end,
        row.module.start,
        row.module.end,
    )
}

pub(super) fn validate(
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let Some(bindings) = program
        .export_equals_named_type_bindings
        .as_deref()
        .filter(|bindings| !bindings.is_empty())
    else {
        return Ok(());
    };
    if program
        .configuration_diagnostics
        .as_ref()
        .is_none_or(|rows| rows.iter().any(|diagnostic| diagnostic.category == "error"))
    {
        return Err(TypeScriptProgramError::Source);
    }
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    let assignments = program
        .export_equals_bindings
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|assignment| (assignment.source.as_str(), assignment))
        .collect::<BTreeMap<_, _>>();
    let mut imports = bindings
        .iter()
        .map(|row| (site(row), None))
        .collect::<BTreeMap<_, Option<&TypeScriptProgramImport>>>();
    for import in &program.imports {
        cancellation.check()?;
        if let Some(authority) = imports.get_mut(&(
            import.importer.as_str(),
            import.statement_start,
            import.statement_end,
            import.literal_start,
            import.literal_end,
        )) {
            *authority = Some(import);
        }
    }

    let mut previous: Option<(&str, usize)> = None;
    let mut traces = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut remaining_lookups = program
        .lookup_end
        .checked_sub(program.lookup_start)
        .ok_or(TypeScriptProgramError::Lookup)?;
    for group in bindings.chunk_by(|left, right| site(left) == site(right)) {
        cancellation.check()?;
        let first = group.first().ok_or(TypeScriptProgramError::Identity)?;
        let importer = first.importer.as_str();
        let provider = first.provider.as_str();
        if group.len() > MAX_NAMES_PER_STATEMENT {
            return Err(TypeScriptProgramError::Limit);
        }
        if previous.is_some_and(|(path, end)| {
            if path == importer {
                end > first.statement.start
            } else {
                package_context::js_compare(path, importer).is_gt()
            }
        }) || group.iter().any(|binding| binding.provider != provider)
        {
            return Err(TypeScriptProgramError::Identity);
        }
        previous = Some((importer, first.statement.end));
        let assignment = assignments
            .get(provider)
            .ok_or(TypeScriptProgramError::Identity)?;
        let source = project_text(importer, inventory, members, &reads)?;
        let target = project_text(provider, inventory, members, &reads)?;
        let import = imports
            .get(&site(first))
            .copied()
            .flatten()
            .ok_or(TypeScriptProgramError::Identity)?;
        if import.compiler_import != Some(true)
            || import.side_effect_only != Some(false)
            || import.target.as_deref() != Some(provider)
            || !matches!(import.symbol_declaration_files.as_slice(), [path] if path.as_str() == provider)
        {
            return Err(TypeScriptProgramError::Source);
        }
        if traces.insert((import.lookup_start, import.lookup_end)) {
            let trace = lookups
                .get(import.lookup_start..import.lookup_end)
                .ok_or(TypeScriptProgramError::Lookup)?;
            remaining_lookups = remaining_lookups
                .checked_sub(trace.len())
                .ok_or(TypeScriptProgramError::Limit)?;
            selected_provider(trace, provider, cancellation)?;
        }
        validate_statement(group, first, import, source, cancellation)?;
        for binding in group {
            cancellation.check()?;
            if !names.insert((importer, binding.name.as_str())) {
                return Err(TypeScriptProgramError::Identity);
            }
            validate_target(binding, assignment, target, cancellation)?;
        }
    }
    Ok(())
}

fn project_text<'a>(
    path: &str,
    inventory: &Inventory<'a>,
    members: &BTreeSet<&str>,
    reads: &BTreeSet<&str>,
) -> Result<&'a str, TypeScriptProgramError> {
    let input = inventory
        .files
        .get(path)
        .filter(|input| input.origin == TypeScriptProgramOrigin::Project && members.contains(path))
        .ok_or(TypeScriptProgramError::Identity)?;
    if !reads.contains(path) {
        return Err(TypeScriptProgramError::Lookup);
    }
    Ok(input.text)
}

fn selected_provider(
    trace: &[TypeScriptProgramLookup],
    provider: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut selected = false;
    for entry in trace {
        cancellation.check()?;
        if entry.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Err(TypeScriptProgramError::Lookup);
        }
        selected |= entry.path == provider
            && entry.outcome == TypeScriptProgramLookupOutcome::Present
            && matches!(
                entry.operation,
                TypeScriptProgramLookupOperation::ReadFile
                    | TypeScriptProgramLookupOperation::FileExists
            );
    }
    if !selected {
        return Err(TypeScriptProgramError::Lookup);
    }
    Ok(())
}

fn validate_statement(
    group: &[Binding],
    first: &Binding,
    import: &TypeScriptProgramImport,
    text: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    const SOURCE: TypeScriptProgramError = TypeScriptProgramError::Source;
    let module = source_range(first.module, text)?;
    if !["./", "../"]
        .into_iter()
        .any(|prefix| import.literal.starts_with(prefix))
        || import.literal.contains('\\')
        || !["'", "\""].into_iter().any(|quote| {
            module
                .strip_prefix(quote)
                .and_then(|value| value.strip_suffix(quote))
                == Some(import.literal.as_str())
        })
    {
        return Err(SOURCE);
    }
    let head = text
        .get(first.statement.start..first.module.start)
        .and_then(|head| head.strip_prefix("import"))
        .ok_or(SOURCE)?;
    let after_import = umd_trivia(head, cancellation)?;
    let clause_type = !after_import.starts_with('{');
    let clause = if clause_type {
        if after_import.len() == head.len() {
            return Err(SOURCE);
        }
        let rest = after_import.strip_prefix("type").ok_or(SOURCE)?;
        umd_trivia(rest, cancellation)?
    } else {
        after_import
    };
    let mut pending = clause.strip_prefix('{').ok_or(SOURCE)?;
    for (index, row) in group.iter().enumerate() {
        cancellation.check()?;
        if !contains_range(first.statement, row.imported)
            || row.imported.end >= first.module.start
            || umd_identifier(row.imported, text)? != row.name
        {
            return Err(SOURCE);
        }
        let member = umd_trivia(pending, cancellation)?;
        let start = first.module.start.checked_sub(member.len()).ok_or(SOURCE)?;
        let prefix = text.get(start..row.imported.start).ok_or(SOURCE)?;
        let specifier_type = !prefix.is_empty();
        if specifier_type {
            let rest = prefix.strip_prefix("type").ok_or(SOURCE)?;
            if clause_type || rest.is_empty() || !umd_trivia(rest, cancellation)?.is_empty() {
                return Err(SOURCE);
            }
        }
        if row.import_type_only != (clause_type || specifier_type) {
            return Err(SOURCE);
        }
        let tail = text
            .get(row.imported.end..first.module.start)
            .ok_or(SOURCE)?;
        let separator = umd_trivia(tail, cancellation)?;
        pending = if index + 1 == group.len() {
            separator.strip_prefix(',').unwrap_or(separator)
        } else {
            separator.strip_prefix(',').ok_or(SOURCE)?
        };
    }
    let from = umd_trivia(pending, cancellation)?
        .strip_prefix('}')
        .ok_or(SOURCE)?;
    let after_from = umd_trivia(from, cancellation)?
        .strip_prefix("from")
        .ok_or(SOURCE)?;
    let tail = text
        .get(first.module.end..first.statement.end)
        .ok_or(SOURCE)?;
    if !umd_trivia(after_from, cancellation)?.is_empty()
        || !matches!(umd_trivia(tail, cancellation)?, "" | ";")
    {
        return Err(SOURCE);
    }
    Ok(())
}

fn validate_target(
    binding: &Binding,
    assignment: &TypeScriptProgramExportEqualsBinding,
    text: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    const SOURCE: TypeScriptProgramError = TypeScriptProgramError::Source;
    let target = binding.target;
    if !contains_range(assignment.namespace.declaration, target.declaration)
        || target.declaration.start <= assignment.namespace.name.end
        || target.declaration.end >= assignment.namespace.declaration.end
        || umd_declaration_name(target, text)? != binding.name
    {
        return Err(SOURCE);
    }
    let prefix = text
        .get(target.declaration.start..target.name.start)
        .and_then(|prefix| prefix.strip_prefix("export"))
        .ok_or(SOURCE)?;
    let after_export = umd_trivia(prefix, cancellation)?;
    let after_type = after_export.strip_prefix("type").ok_or(SOURCE)?;
    let tail = text
        .get(target.name.end..target.declaration.end)
        .ok_or(SOURCE)?;
    if after_export.len() == prefix.len()
        || after_type.is_empty()
        || !umd_trivia(after_type, cancellation)?.is_empty()
        || !umd_trivia(tail, cancellation)?.starts_with(['=', '<'])
    {
        return Err(SOURCE);
    }
    Ok(())
}
