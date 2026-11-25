//! Correlates configured named import bindings with physical Program witnesses.
//! Native entity identity and agreement between applicable Programs belong to
//! the downstream projector, which can distinguish separate same-name owners.

use super::*;

pub(super) const MAX_BINDINGS: usize = 4096;
const MAX_DECLARATIONS: usize = 64;
const MAX_NAMED_STATEMENT_BYTES: usize = 64 * 1024;

type ImportSite<'a> = (&'a str, usize, usize, usize, usize);

#[derive(Clone, Copy, PartialEq, Eq)]
enum BindingShape {
    Alias,
    DirectAugmentation,
}

pub(super) fn validate(
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let sections = [
        (
            BindingShape::Alias,
            program
                .aliased_import_bindings
                .as_deref()
                .unwrap_or_default(),
        ),
        (
            BindingShape::DirectAugmentation,
            program
                .unaliased_augmented_import_bindings
                .as_deref()
                .unwrap_or_default(),
        ),
    ];
    if sections.iter().all(|(_, bindings)| bindings.is_empty()) {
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
    for (shape, bindings) in sections {
        validate_bindings(
            shape,
            bindings,
            &imports,
            inventory,
            members,
            &reads,
            lookups,
            cancellation,
        )?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "borrows the common bounded Program witnesses for both shapes"
)]
fn validate_bindings(
    shape: BindingShape,
    bindings: &[TypeScriptProgramAliasedImportBinding],
    imports: &BTreeMap<ImportSite<'_>, &TypeScriptProgramImport>,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    reads: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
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
        let source = project_source(importer, inventory, members, reads)?;
        if ![".ts", ".tsx", ".cts", ".mts"]
            .iter()
            .any(|suffix| importer.ends_with(suffix))
            || !(binding.module.starts_with("./") || binding.module.starts_with("../"))
        {
            return Err(TypeScriptProgramError::Source);
        }
        match shape {
            BindingShape::Alias => validate_written_alias(binding, source, cancellation)?,
            BindingShape::DirectAugmentation => {
                validate_written_unaliased(binding, source, cancellation)?
            }
        }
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
        project_source(&binding.physical_module, inventory, members, reads)?;
        validate_selected_module(
            import,
            lookups,
            shape == BindingShape::DirectAugmentation,
            cancellation,
        )?;
        validate_declarations(
            shape,
            binding,
            import,
            inventory,
            members,
            reads,
            cancellation,
        )?;
    }
    Ok(())
}

pub(super) fn project_source<'a>(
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

fn validate_written_unaliased(
    binding: &TypeScriptProgramAliasedImportBinding,
    source: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let statement = source_range(binding.statement, source)?;
    if statement.len() > MAX_NAMED_STATEMENT_BYTES {
        return Err(TypeScriptProgramError::Limit);
    }
    source_range(binding.module_literal, source)?;
    if binding.type_only
        || binding.specifier != binding.imported
        || binding.imported != binding.local
        || binding.imported_name != binding.local_name
        || !contains_range(binding.statement, binding.specifier)
        || !contains_range(binding.statement, binding.module_literal)
        || binding.specifier.end >= binding.module_literal.start
        || umd_identifier(binding.imported, source)? != binding.imported_name
    {
        return Err(TypeScriptProgramError::Source);
    }

    let head = source
        .get(binding.statement.start..binding.module_literal.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let after_import = head
        .strip_prefix("import")
        .ok_or(TypeScriptProgramError::Source)?;
    let mut clause = umd_trivia(after_import, cancellation)?;
    if !clause.starts_with('{') {
        if clause.len() == after_import.len() {
            return Err(TypeScriptProgramError::Source);
        }
        let (_, after_default_name) = named_identifier(clause)?;
        let comma = umd_trivia(after_default_name, cancellation)?
            .strip_prefix(',')
            .ok_or(TypeScriptProgramError::Source)?;
        clause = umd_trivia(comma, cancellation)?;
    }
    let mut members = clause
        .strip_prefix('{')
        .ok_or(TypeScriptProgramError::Source)?;
    let mut witnessed = false;
    loop {
        let member = umd_trivia(members, cancellation)?;
        if let Some(after_members) = member.strip_prefix('}') {
            let from = umd_trivia(after_members, cancellation)?
                .strip_prefix("from")
                .ok_or(TypeScriptProgramError::Source)?;
            let tail = source
                .get(binding.module_literal.end..binding.statement.end)
                .ok_or(TypeScriptProgramError::Source)?;
            if !witnessed
                || !umd_trivia(from, cancellation)?.is_empty()
                || !matches!(umd_trivia(tail, cancellation)?, "" | ";")
            {
                return Err(TypeScriptProgramError::Source);
            }
            return Ok(());
        }
        let start = binding.module_literal.start - member.len();
        let (first, after_first) = named_identifier(member)?;
        let mut separator = umd_trivia(after_first, cancellation)?;
        if start == binding.specifier.start {
            if binding.module_literal.start - after_first.len() != binding.specifier.end
                || !separator.starts_with([',', '}'])
            {
                return Err(TypeScriptProgramError::Source);
            }
            witnessed = true;
        } else {
            if first == "type" && !separator.starts_with([',', '}']) {
                let (next, rest) = named_identifier(separator)?;
                if next != "as" {
                    separator = umd_trivia(rest, cancellation)?;
                }
            }
            if !separator.starts_with([',', '}']) {
                let (keyword, name) = named_identifier(separator)?;
                if keyword != "as" {
                    return Err(TypeScriptProgramError::Source);
                }
                let (_, rest) = named_identifier(umd_trivia(name, cancellation)?)?;
                separator = umd_trivia(rest, cancellation)?;
            }
        }
        if let Some(after_comma) = separator.strip_prefix(',') {
            members = after_comma;
        } else if separator.starts_with('}') {
            members = separator;
        } else {
            return Err(TypeScriptProgramError::Source);
        }
    }
}

pub(super) fn named_identifier(text: &str) -> Result<(&str, &str), TypeScriptProgramError> {
    let end = text
        .find(|ch: char| ch.is_whitespace() || matches!(ch, ',' | '}' | '/' | '\u{feff}'))
        .unwrap_or(text.len());
    let (name, rest) = text.split_at(end);
    rootlight_adapter_sdk::canonical_ecmascript_identifier(name, 256)
        .map(|_| (name, rest))
        .ok_or(TypeScriptProgramError::Source)
}

pub(super) fn validate_selected_module(
    import: &TypeScriptProgramImport,
    lookups: &[TypeScriptProgramLookup],
    require_complete: bool,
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
        if require_complete && lookup.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Err(TypeScriptProgramError::Lookup);
        }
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
    shape: BindingShape,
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
    let mut base_interface = false;
    let mut witnessed_files = BTreeSet::new();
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
        let physical = path == binding.physical_module.as_str();
        base |= physical;
        if shape == BindingShape::DirectAugmentation {
            let interface =
                declaration.kind == TypeScriptProgramAliasedImportDeclarationKind::Interface;
            if !interface
                && !(physical
                    && declaration.kind == TypeScriptProgramAliasedImportDeclarationKind::Variable)
            {
                return Err(TypeScriptProgramError::Source);
            }
            base_interface |= physical && interface;
            witnessed_files.insert(path);
        }
        let source = project_source(path, inventory, members, reads)?;
        if shape == BindingShape::DirectAugmentation
            && declaration.kind == TypeScriptProgramAliasedImportDeclarationKind::Interface
            && !source_range(declaration.declaration, source)?.ends_with('}')
        {
            return Err(TypeScriptProgramError::Source);
        }
        validate_declaration_text(declaration, source, &binding.imported_name, cancellation)?;
    }
    if !base
        || (shape == BindingShape::DirectAugmentation
            && (!base_interface || witnessed_files.len() < 2 || witnessed_files != module_files))
    {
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
