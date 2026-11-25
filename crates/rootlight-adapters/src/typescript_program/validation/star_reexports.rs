//! Correlates one-hop wildcard evidence with authenticated project bytes and exact lookup windows.
use super::aliased_imports::{project_source, validate_selected_module};
use super::direct_imported_class::written_bindings;
use super::explicit_interface_reexports::{ImportKey, import_key};
use super::*;

const MAX_SITES: usize = 4096;
const MAX_BRANCHES: usize = 16384;

fn rows(p: &TypeScriptCapturedProgram) -> &[TypeScriptProgramStarFunctionReexport] {
    p.star_function_reexports.as_deref().unwrap_or_default()
}

pub(super) fn validate_agreement(
    programs: &[TypeScriptCapturedProgram],
    cancel: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut votes = BTreeMap::new();
    let mut members = BTreeMap::<&str, usize>::new();
    let (mut total, mut branches) = (0, 0);
    for p in programs {
        for row in rows(p) {
            cancel.check()?;
            total += 1;
            branches += row.barrel.stars.len();
            if total > MAX_SITES || branches > MAX_BRANCHES {
                return Err(TypeScriptProgramError::Limit);
            }
            members.entry(&row.source).or_default();
            let (original, count) = votes
                .entry((row.source.as_str(), row.import.name.start))
                .or_insert((row, 0));
            if *original != row {
                return Err(TypeScriptProgramError::Identity);
            }
            *count += 1;
        }
    }
    if votes.is_empty() {
        return Ok(());
    }
    for p in programs {
        for file in &p.source_files {
            cancel.check()?;
            if file.origin == TypeScriptProgramOrigin::Project
                && let Some(n) = members.get_mut(file.path.as_str())
            {
                *n += 1;
            }
        }
    }
    if votes
        .into_iter()
        .any(|((path, _), (_, n))| members.get(path) != Some(&n))
    {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}

fn route<'a>(
    imports: &BTreeMap<ImportKey<'a>, Option<&'a TypeScriptProgramImport>>,
    key: ImportKey<'_>,
    target: Option<&str>,
) -> Result<&'a TypeScriptProgramImport, TypeScriptProgramError> {
    let row = imports
        .get(&key)
        .copied()
        .flatten()
        .ok_or(TypeScriptProgramError::Source)?;
    if row.compiler_import != Some(true)
        || row.side_effect_only != Some(false)
        || row.target.as_deref() != target
        || match target {
            Some(path) => !matches!(row.symbol_declaration_files.as_slice(),[owner] if owner==path),
            None => !row.symbol_declaration_files.is_empty(),
        }
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(row)
}

// An absent relative stem requires all Node TypeScript and JavaScript file probes and the directory.
fn absent(
    row: &TypeScriptProgramImport,
    lookups: &[TypeScriptProgramLookup],
    diagnostics: &BTreeSet<&str>,
    cancel: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut dirs = row
        .importer
        .trim_start_matches('/')
        .split('/')
        .collect::<Vec<_>>();
    dirs.pop();
    for part in row.literal.split('/') {
        match part {
            "." => {}
            ".." if dirs.len() > 1 => {
                dirs.pop();
            }
            "" | ".." => return Err(TypeScriptProgramError::Path),
            plain => dirs.push(plain),
        }
    }
    let stem = format!("/{}", dirs.join("/"));
    if !stem.starts_with(PROJECT_PREFIX) || dirs.last().is_none_or(|name| name.contains('.')) {
        return Err(TypeScriptProgramError::Path);
    }
    if !diagnostics.contains(
        format!(
            "Cannot find module '{}' or its corresponding type declarations.",
            row.literal
        )
        .as_str(),
    ) {
        return Err(TypeScriptProgramError::Source);
    }
    let mut missing = [".ts", ".tsx", ".d.ts", ".js", ".jsx"]
        .map(|suffix| format!("{stem}{suffix}"))
        .into_iter()
        .collect::<BTreeSet<_>>();
    let mut directory = false;
    for lookup in lookups
        .get(row.lookup_start..row.lookup_end)
        .ok_or(TypeScriptProgramError::Lookup)?
    {
        cancel.check()?;
        match lookup.operation {
            TypeScriptProgramLookupOperation::FileExists
            | TypeScriptProgramLookupOperation::ReadFile => {
                if lookup.outcome != TypeScriptProgramLookupOutcome::KnownAbsent {
                    return Err(TypeScriptProgramError::Lookup);
                }
                missing.remove(&lookup.path);
            }
            TypeScriptProgramLookupOperation::DirectoryExists if lookup.path == stem => {
                if lookup.outcome != TypeScriptProgramLookupOutcome::KnownAbsent {
                    return Err(TypeScriptProgramError::Lookup);
                }
                directory = true;
            }
            _ => {}
        }
    }
    if !missing.is_empty() || !directory {
        return Err(TypeScriptProgramError::Lookup);
    }
    Ok(())
}

fn written(
    source: &str,
    branch: &TypeScriptProgramStarBranch,
    cancel: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let head = source
        .get(branch.statement.start..branch.module_literal.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let tail = source
        .get(branch.module_literal.end..branch.statement.end)
        .ok_or(TypeScriptProgramError::Source)?;
    let head = umd_trivia(
        head.strip_prefix("export")
            .ok_or(TypeScriptProgramError::Source)?,
        cancel,
    )?;
    let head = umd_trivia(
        head.strip_prefix('*')
            .ok_or(TypeScriptProgramError::Source)?,
        cancel,
    )?;
    if !umd_trivia(
        head.strip_prefix("from")
            .ok_or(TypeScriptProgramError::Source)?,
        cancel,
    )?
    .is_empty()
        || !matches!(umd_trivia(tail, cancel)?, "" | ";")
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

pub(super) fn validate(
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancel: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if rows(program).is_empty() {
        return Ok(());
    }
    if program
        .configuration_diagnostics
        .as_ref()
        .is_none_or(|rows| rows.iter().any(|r| r.category == "error"))
    {
        return Err(TypeScriptProgramError::Source);
    }
    let reads = bounded_program_source_reads::<true>(program, members, lookups, cancel)?;
    let mut imports = BTreeMap::new();
    for row in rows(program) {
        cancel.check()?;
        imports.insert(
            import_key(&row.source, row.import.statement, row.import.module_literal),
            None,
        );
        for branch in &row.barrel.stars {
            imports.insert(
                import_key(&row.barrel.path, branch.statement, branch.module_literal),
                None,
            );
        }
    }
    for i in &program.imports {
        cancel.check()?;
        if let Some(slot) = imports.get_mut(&(
            i.importer.as_str(),
            i.statement_start,
            i.statement_end,
            i.literal_start,
            i.literal_end,
        )) {
            if slot.replace(i).is_some() {
                return Err(TypeScriptProgramError::Identity);
            }
        }
    }
    let diagnostics = program
        .diagnostics
        .iter()
        .filter(|r| r.code == 2307 && r.category == "error")
        .map(|r| r.message.as_str())
        .collect::<BTreeSet<_>>();
    let mut checked = BTreeSet::new();
    let mut parsed = BTreeMap::new();
    let mut prior: Option<(&str, usize)> = None;
    for w in rows(program) {
        cancel.check()?;
        let name = w.import.name;
        let source = w.source.as_str();
        let barrel = w.barrel.path.as_str();
        let terminal = w.target.path.as_str();
        if source == barrel
            || source == terminal
            || barrel == terminal
            || w.barrel.stars.is_empty()
            || prior.is_some_and(|(path, end)| {
                if path == source {
                    end > name.start
                } else {
                    package_context::js_compare(path, source).is_gt()
                }
            })
        {
            return Err(TypeScriptProgramError::Identity);
        }
        prior = Some((source, name.end));
        let consumer = project_source(source, inventory, members, &reads)?;
        let transit = project_source(barrel, inventory, members, &reads)?;
        let leaf = project_source(terminal, inventory, members, &reads)?;
        let key = import_key(source, w.import.statement, w.import.module_literal);
        let import = route(&imports, key, Some(barrel))?;
        let fields = match parsed.entry(key) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                validate_selected_module(import, lookups, true, cancel)?;
                e.insert(written_bindings(
                    &TypeScriptProgramDirectClassImport {
                        statement: w.import.statement,
                        module_literal: w.import.module_literal,
                        local: name,
                        imported: Some(name),
                    },
                    consumer,
                    &import.literal,
                    cancel,
                )?)
            }
        };
        let terminal_name = umd_identifier(w.target.name, leaf)?;
        if fields.get(&(name.start, name.end)) != Some(&Some(name))
            || umd_identifier(name, consumer)? != terminal_name
            || !terminal.ends_with(".d.ts")
            || !matches!(
                leaf.get(w.target.declaration.start..w.target.name.start),
                Some("export function " | "export declare function ")
            )
            || !source_range(w.target.declaration, leaf)?.contains('(')
            || !contains_range(w.target.declaration, w.target.name)
        {
            return Err(TypeScriptProgramError::Source);
        }
        let mut selected = 0;
        let mut end = 0;
        for branch in &w.barrel.stars {
            cancel.check()?;
            let target = branch.target.as_deref();
            if branch.statement.start < end {
                return Err(TypeScriptProgramError::Identity);
            }
            end = branch.statement.end;
            let key = import_key(barrel, branch.statement, branch.module_literal);
            let observed = route(&imports, key, target)?;
            if !(observed.literal.starts_with("./") || observed.literal.starts_with("../")) {
                return Err(TypeScriptProgramError::Path);
            }
            selected += usize::from(target == Some(terminal));
            if checked.insert(key) {
                written(transit, branch, cancel)?;
                if let Some(path) = target {
                    if path == barrel || !path.ends_with(".d.ts") {
                        return Err(TypeScriptProgramError::Source);
                    }
                    project_source(path, inventory, members, &reads)?;
                    validate_selected_module(observed, lookups, true, cancel)?;
                } else {
                    absent(observed, lookups, &diagnostics, cancel)?;
                }
            }
        }
        if selected != 1 {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}
