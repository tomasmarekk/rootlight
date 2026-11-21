//! Correlates configured named import aliases with physical Program witnesses.
//! Native entity identity and agreement between applicable Programs belong to
//! the downstream projector, which can distinguish separate same-name owners.

use super::*;

pub(super) const MAX_BINDINGS: usize = 4096;
const MAX_DECLARATIONS: usize = 64;

pub(super) fn validate(
    bindings: &[TypeScriptProgramAliasedImportBinding],
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if bindings.is_empty() {
        return Ok(());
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
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    // The enclosing validator has already rejected duplicate statement/literal keys.
    let mut imports = BTreeMap::new();
    for import in &program.imports {
        cancellation.check()?;
        imports.insert(
            (
                import.importer.as_str(),
                import.statement_start,
                import.statement_end,
                import.literal_start,
                import.literal_end,
            ),
            import,
        );
    }
    let mut previous: Option<(&str, usize, usize)> = None;
    for binding in bindings {
        cancellation.check()?;
        let importer = binding.importer.as_str();
        if previous.is_some_and(|(path, start, end)| {
            if path == importer {
                start >= binding.imported.start || end > binding.specifier.start
            } else {
                package_context::js_compare(path, importer).is_gt()
            }
        }) {
            return Err(TypeScriptProgramError::Identity);
        }
        previous = Some((importer, binding.imported.start, binding.specifier.end));
        let source = project_source(importer, inventory, members, &reads)?;
        if ![".ts", ".tsx", ".cts", ".mts"]
            .iter()
            .any(|suffix| importer.ends_with(suffix))
            || !(binding.module.starts_with("./") || binding.module.starts_with("../"))
        {
            return Err(TypeScriptProgramError::Source);
        }
        validate_written_alias(binding, source, cancellation)?;
        let import = imports
            .get(&(
                importer,
                binding.statement.start,
                binding.statement.end,
                binding.module_literal.start,
                binding.module_literal.end,
            ))
            .ok_or(TypeScriptProgramError::Source)?;
        if import.compiler_import != Some(true)
            || import.side_effect_only != Some(false)
            || import.literal != binding.module
            || import.target.as_deref() != Some(binding.physical_module.as_str())
        {
            return Err(TypeScriptProgramError::Source);
        }
        project_source(&binding.physical_module, inventory, members, &reads)?;
        validate_selected_module(import, lookups, cancellation)?;
        validate_declarations(binding, import, inventory, members, &reads, cancellation)?;
    }
    Ok(())
}

fn project_source<'a>(
    path: &str,
    inventory: &Inventory<'a>,
    members: &BTreeSet<&str>,
    reads: &BTreeSet<&str>,
) -> Result<&'a str, TypeScriptProgramError> {
    let input = inventory
        .files
        .get(path)
        .ok_or(TypeScriptProgramError::Identity)?;
    if !members.contains(path) || input.origin != TypeScriptProgramOrigin::Project {
        return Err(TypeScriptProgramError::Identity);
    }
    if !reads.contains(path) {
        return Err(TypeScriptProgramError::Lookup);
    }
    Ok(input.text)
}

fn validate_written_alias(
    binding: &TypeScriptProgramAliasedImportBinding,
    source: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let statement = source_range(binding.statement, source)?;
    source_range(binding.module_literal, source)?;
    source_range(binding.specifier, source)?;
    if !contains_range(binding.statement, binding.specifier)
        || !contains_range(binding.statement, binding.module_literal)
        || !contains_range(binding.specifier, binding.imported)
        || !contains_range(binding.specifier, binding.local)
        || binding.imported.end >= binding.local.start
        || binding.local.end != binding.specifier.end
        || binding.specifier.end >= binding.module_literal.start
        || umd_identifier(binding.imported, source)? != binding.imported_name
        || umd_identifier(binding.local, source)? != binding.local_name
    {
        return Err(TypeScriptProgramError::Source);
    }
    let before_alias = source
        .get(binding.imported.end..binding.local.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let alias = umd_trivia(before_alias, cancellation)?;
    if alias.len() == before_alias.len() || !keyword_trivia(alias, "as", cancellation)?.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }
    let specifier_prefix = source
        .get(binding.specifier.start..binding.imported.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let specifier_type = !specifier_prefix.is_empty();
    if specifier_type && !keyword_trivia(specifier_prefix, "type", cancellation)?.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }

    let after_import = statement
        .strip_prefix("import")
        .ok_or(TypeScriptProgramError::Source)?;
    let clause = umd_trivia(after_import, cancellation)?;
    if clause.len() == after_import.len() && !clause.starts_with('{') {
        return Err(TypeScriptProgramError::Source);
    }
    let clause_type = if let Some(rest) = clause.strip_prefix("type") {
        let next = umd_trivia(rest, cancellation)?;
        // A default binding named `type` followed by a comma is a value import.
        next.starts_with('{') || (rest.len() != next.len() && !next.starts_with(','))
    } else {
        false
    };
    if binding.type_only != (specifier_type || clause_type) {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

fn validate_selected_module(
    import: &TypeScriptProgramImport,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let path = import
        .target
        .as_deref()
        .ok_or(TypeScriptProgramError::Source)?;
    let mut selected = false;
    for lookup in lookups
        .get(import.lookup_start..import.lookup_end)
        .ok_or(TypeScriptProgramError::Lookup)?
    {
        cancellation.check()?;
        selected |= lookup.path == path
            && lookup.outcome == TypeScriptProgramLookupOutcome::Present
            && matches!(
                lookup.operation,
                TypeScriptProgramLookupOperation::ReadFile
                    | TypeScriptProgramLookupOperation::FileExists
            );
    }
    if !selected {
        return Err(TypeScriptProgramError::Lookup);
    }
    Ok(())
}

fn validate_declarations(
    binding: &TypeScriptProgramAliasedImportBinding,
    import: &TypeScriptProgramImport,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    reads: &BTreeSet<&str>,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if binding.declarations.len() > MAX_DECLARATIONS {
        return Err(TypeScriptProgramError::Limit);
    }
    let mut previous: Option<(&str, usize)> = None;
    let mut base = false;
    let module_files: BTreeSet<_> = import
        .symbol_declaration_files
        .iter()
        .map(String::as_str)
        .collect();
    for declaration in &binding.declarations {
        cancellation.check()?;
        let path = declaration.path.as_str();
        if !module_files.contains(path)
            || previous.is_some_and(|(prior, end)| {
                if prior == path {
                    end > declaration.declaration.start
                } else {
                    package_context::js_compare(prior, path).is_gt()
                }
            })
        {
            return Err(TypeScriptProgramError::Identity);
        }
        previous = Some((path, declaration.declaration.end));
        base |= path == binding.physical_module.as_str();
        let source = project_source(path, inventory, members, reads)?;
        validate_declaration_text(declaration, source, &binding.imported_name, cancellation)?;
    }
    if !base {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

fn validate_declaration_text(
    declaration: &TypeScriptProgramAliasedImportDeclaration,
    source: &str,
    name: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    use TypeScriptProgramAliasedImportDeclarationKind as Kind;

    source_range(declaration.declaration, source)?;
    if !contains_range(declaration.declaration, declaration.name)
        || umd_identifier(declaration.name, source)? != name
    {
        return Err(TypeScriptProgramError::Source);
    }
    let mut prefix = source
        .get(declaration.declaration.start..declaration.name.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let keyword = match declaration.kind {
        Kind::Variable if prefix.is_empty() => {
            let tail = source
                .get(declaration.name.end..declaration.declaration.end)
                .ok_or(TypeScriptProgramError::Source)?;
            let tail = umd_trivia(tail, cancellation)?;
            return if tail.is_empty() || tail.starts_with([':', '=', '!']) {
                Ok(())
            } else {
                Err(TypeScriptProgramError::Source)
            };
        }
        Kind::Variable => return Err(TypeScriptProgramError::Source),
        Kind::Interface => "interface",
        Kind::Function => "function",
        Kind::Class => "class",
        Kind::TypeAlias => "type",
        Kind::Enum => "enum",
    };
    while let Some(modifier) = ["export", "declare", "default", "abstract", "async", "const"]
        .into_iter()
        .find(|&modifier| prefix.starts_with(modifier))
    {
        prefix = keyword_trivia(prefix, modifier, cancellation)?;
    }
    if declaration.kind == Kind::Function
        && let Some(rest) = prefix.strip_prefix(keyword)
        && let Some(after_star) = umd_trivia(rest, cancellation)?.strip_prefix('*')
        && umd_trivia(after_star, cancellation)?.is_empty()
    {
        return Ok(());
    }
    if !keyword_trivia(prefix, keyword, cancellation)?.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}
