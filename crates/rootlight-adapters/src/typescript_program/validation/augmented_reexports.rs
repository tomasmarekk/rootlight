//! Requires two physical routes and the complete base plus external Interface ownership.
use super::aliased_imports::{project_source, validate_selected_module};
use super::direct_imported_class::written_bindings;
use super::explicit_interface_reexports::{ImportKey, import_key, written_reexports};
use super::*;
const MAX_SITES: usize = 4096;
const MAX_DECLARATIONS: usize = 16384;

fn rows(p: &TypeScriptCapturedProgram) -> &[TypeScriptProgramAugmentedReexport] {
    p.explicit_augmented_interface_reexports
        .as_deref()
        .unwrap_or_default()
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
            branches += row.declarations.len();
            if total > MAX_SITES || branches > MAX_DECLARATIONS {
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
    target: &str,
) -> Result<&'a TypeScriptProgramImport, TypeScriptProgramError> {
    let row = imports
        .get(&key)
        .copied()
        .flatten()
        .ok_or(TypeScriptProgramError::Source)?;
    if row.compiler_import != Some(true)
        || row.side_effect_only != Some(false)
        || row.target.as_deref() != Some(target)
        || !(row.literal.starts_with("./") || row.literal.starts_with("../"))
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(row)
}

fn validate_decl<'a>(
    declaration: &'a TypeScriptProgramAugmentedDeclaration,
    source: &str,
    name: &str,
    physical: &str,
    inventory: &Inventory<'_>,
) -> Result<(), TypeScriptProgramError> {
    let written = source_range(declaration.declaration, source)?;
    let prefix = source
        .get(declaration.declaration.start..declaration.name.start)
        .ok_or(TypeScriptProgramError::Source)?;
    if declaration.kind != TypeScriptProgramAliasedImportDeclarationKind::Interface
        || !contains_range(declaration.declaration, declaration.name)
        || umd_identifier(declaration.name, source)? != name
        || !written.ends_with('}')
    {
        return Err(TypeScriptProgramError::Source);
    }
    if declaration.path == physical {
        if declaration.augmentation.is_some() || prefix != "export interface " {
            return Err(TypeScriptProgramError::Source);
        }
        return Ok(());
    }
    let owner = declaration
        .augmentation
        .as_ref()
        .ok_or(TypeScriptProgramError::Source)?;
    let leading = source
        .get(owner.statement.start..owner.literal.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let head = source
        .get(owner.literal.end..declaration.declaration.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let after = source
        .get(declaration.declaration.end..owner.statement.end)
        .ok_or(TypeScriptProgramError::Source)?;
    if prefix != "interface "
        || leading != "declare module "
        || !head.trim_start().starts_with('{')
        || !after.trim_end().ends_with('}')
        || !contains_range(owner.statement, owner.literal)
        || !contains_range(owner.statement, declaration.declaration)
    {
        return Err(TypeScriptProgramError::Source);
    }
    let literal = source_range(owner.literal, source)?;
    let text = match literal.as_bytes() {
        [q @ (b'\'' | b'"'), .., end] if q == end => &literal[1..literal.len() - 1],
        _ => return Err(TypeScriptProgramError::Source),
    };
    if text.len() > 256
        || !(text.starts_with("./") || text.starts_with("../"))
        || text.contains(['\\', ':', '\0'])
    {
        return Err(TypeScriptProgramError::Path);
    }
    let mut parts = declaration
        .path
        .strip_prefix(PROJECT_PREFIX)
        .ok_or(TypeScriptProgramError::Path)?
        .split('/')
        .collect::<Vec<_>>();
    parts.pop();
    for part in text.split('/') {
        match part {
            "." => {}
            ".." => {
                parts.pop().ok_or(TypeScriptProgramError::Path)?;
            }
            "" => return Err(TypeScriptProgramError::Path),
            p => parts.push(p),
        }
    }
    let base = format!("{PROJECT_PREFIX}{}", parts.join("/"));
    let candidates = if base.ends_with(".ts") || base.ends_with(".tsx") {
        vec![base]
    } else {
        [
            ".ts",
            ".tsx",
            ".d.ts",
            "/index.ts",
            "/index.tsx",
            "/index.d.ts",
        ]
        .map(|suffix| format!("{base}{suffix}"))
        .to_vec()
    };
    let mut occupied = candidates
        .iter()
        .filter(|path| inventory.files.contains_key(path.as_str()));
    if occupied.next().map(String::as_str) != Some(physical) || occupied.next().is_some() {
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
        imports.insert(
            import_key(
                &row.barrel.path,
                row.barrel.statement,
                row.barrel.module_literal,
            ),
            None,
        );
    }
    for i in &program.imports {
        cancel.check()?;
        if let Some(slot) = imports.get_mut(&(
            i.importer.as_str(),
            i.statement_start,
            i.statement_end,
            i.literal_start,
            i.literal_end,
        )) && slot.replace(i).is_some()
        {
            return Err(TypeScriptProgramError::Identity);
        }
    }
    let mut checked = BTreeSet::new();
    let mut previous: Option<(&str, usize)> = None;
    for w in rows(program) {
        cancel.check()?;
        let key = import_key(&w.source, w.import.statement, w.import.module_literal);
        let transit = import_key(&w.barrel.path, w.barrel.statement, w.barrel.module_literal);
        let first = route(&imports, key, &w.barrel.path)?;
        let last = route(&imports, transit, &w.physical_module)?;
        let source = w.source.as_str();
        if w.source == w.barrel.path
            || w.source == w.physical_module
            || w.barrel.path == w.physical_module
            || !matches!(first.symbol_declaration_files.as_slice(),[path] if path==&w.barrel.path)
            || !(2..=64).contains(&w.declarations.len())
            || previous.is_some_and(|(p, end)| {
                if p == source {
                    end > w.import.name.start
                } else {
                    package_context::js_compare(p, source).is_gt()
                }
            })
        {
            return Err(TypeScriptProgramError::Source);
        }
        previous = Some((source, w.import.name.end));
        for (id, route) in [(key, first), (transit, last)] {
            if checked.insert(id) {
                validate_selected_module(route, lookups, true, cancel)?;
            }
        }
        let consumer = project_source(source, inventory, members, &reads)?;
        let barrel = project_source(&w.barrel.path, inventory, members, &reads)?;
        let name = w.import.name;
        let ident = umd_identifier(name, consumer)?;
        if umd_identifier(w.barrel.public, barrel)? != ident
            || umd_identifier(w.barrel.remote, barrel)? != ident
            || written_bindings(
                &TypeScriptProgramDirectClassImport {
                    statement: w.import.statement,
                    module_literal: w.import.module_literal,
                    local: name,
                    imported: Some(name),
                },
                consumer,
                &first.literal,
                cancel,
            )?
            .get(&(name.start, name.end))
                != Some(&Some(name))
            || written_reexports(&w.barrel, barrel, &last.literal, cancel)?
                .get(&(w.barrel.public.start, w.barrel.public.end))
                != Some(&Some(w.barrel.remote))
        {
            return Err(TypeScriptProgramError::Source);
        }
        let mut seen = BTreeSet::new();
        let mut previous = None;
        for d in &w.declarations {
            cancel.check()?;
            if previous.is_some_and(|p| !package_context::js_compare(p, &d.path).is_lt())
                || !seen.insert(d.path.as_str())
            {
                return Err(TypeScriptProgramError::Identity);
            }
            previous = Some(d.path.as_str());
            validate_decl(
                d,
                project_source(&d.path, inventory, members, &reads)?,
                ident,
                &w.physical_module,
                inventory,
            )?;
        }
        if !seen.contains(w.physical_module.as_str())
            || last
                .symbol_declaration_files
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
                != seen
        {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}
