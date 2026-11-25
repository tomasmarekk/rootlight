//! Admit exact named Interface route observations in the compiler result.
//! Worker-owned declaration geometry and the complete barrel census remain
//! required before these observations can authorize a graph change.

use std::collections::btree_map::Entry;

use super::aliased_imports::{project_source, validate_selected_module};
use super::direct_imported_class::{WrittenBindings, named_bindings, written_bindings};
use super::*;

const MAX_WITNESSES: usize = 4096;
pub(super) type ImportKey<'a> = (&'a str, usize, usize, usize, usize);

fn witnesses(
    program: &TypeScriptCapturedProgram,
) -> &[TypeScriptProgramExplicitNamedInterfaceReexport] {
    program
        .explicit_named_interface_reexports
        .as_deref()
        .unwrap_or_default()
}

pub(super) fn check_count(
    programs: &[TypeScriptCapturedProgram],
) -> Result<(), TypeScriptProgramError> {
    programs.iter().try_fold(0_usize, |count, program| {
        count
            .checked_add(witnesses(program).len())
            .filter(|total| *total <= MAX_WITNESSES)
            .ok_or(TypeScriptProgramError::Limit)
    })?;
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
            let (prior, count) = votes
                .entry((source, witness.import.name.start))
                .or_insert((witness, 0_usize));
            if *prior != witness {
                return Err(TypeScriptProgramError::Identity);
            }
            *count += 1;
        }
    }
    if votes.is_empty() {
        return Ok(());
    }
    for program in programs {
        for member in &program.source_files {
            cancellation.check()?;
            if member.origin == TypeScriptProgramOrigin::Project
                && let Some(count) = applicable.get_mut(member.path.as_str())
            {
                *count += 1;
            }
        }
    }
    if votes
        .into_iter()
        .any(|((source, _), (_, count))| applicable.get(source) != Some(&count))
    {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}

pub(super) fn import_key(
    path: &str,
    statement: TypeScriptProgramRange,
    literal: TypeScriptProgramRange,
) -> ImportKey<'_> {
    (
        path,
        statement.start,
        statement.end,
        literal.start,
        literal.end,
    )
}

pub(super) struct SelectedImports<'a>(BTreeMap<ImportKey<'a>, Option<&'a TypeScriptProgramImport>>);

impl<'a> SelectedImports<'a> {
    pub(super) fn new(
        program: &'a TypeScriptCapturedProgram,
        cancellation: &Cancellation,
    ) -> Result<Option<Self>, TypeScriptProgramError> {
        let witnesses = witnesses(program);
        if witnesses.is_empty() {
            return Ok(None);
        }
        let mut rows = BTreeMap::new();
        for witness in witnesses {
            cancellation.check()?;
            rows.insert(
                import_key(
                    &witness.source,
                    witness.import.statement,
                    witness.import.module_literal,
                ),
                None,
            );
            rows.insert(
                import_key(
                    &witness.barrel.path,
                    witness.barrel.statement,
                    witness.barrel.module_literal,
                ),
                None,
            );
        }
        Ok(Some(Self(rows)))
    }

    pub(super) fn observe(&mut self, row: &'a TypeScriptProgramImport) {
        if let Some(selected) = self.0.get_mut(&(
            row.importer.as_str(),
            row.statement_start,
            row.statement_end,
            row.literal_start,
            row.literal_end,
        )) {
            *selected = Some(row);
        }
    }

    fn route(
        &self,
        key: ImportKey<'_>,
        target: &str,
    ) -> Result<&'a TypeScriptProgramImport, TypeScriptProgramError> {
        let row = self
            .0
            .get(&key)
            .copied()
            .flatten()
            .ok_or(TypeScriptProgramError::Source)?;
        if row.compiler_import != Some(true)
            || row.side_effect_only != Some(false)
            || row.target.as_deref() != Some(target)
            || !matches!(row.symbol_declaration_files.as_slice(), [owner] if owner == target)
        {
            return Err(TypeScriptProgramError::Source);
        }
        Ok(row)
    }

    pub(super) fn validate(
        self,
        program: &'a TypeScriptCapturedProgram,
        inventory: &Inventory<'_>,
        members: &BTreeSet<&str>,
        lookups: &[TypeScriptProgramLookup],
        cancellation: &Cancellation,
    ) -> Result<(), TypeScriptProgramError> {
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
        let reads = bounded_program_source_reads::<true>(program, members, lookups, cancellation)?;
        let mut imports = BTreeMap::new();
        let mut reexports = BTreeMap::new();
        let mut previous: Option<(&str, TypeScriptProgramRange)> = None;
        for witness in witnesses(program) {
            cancellation.check()?;
            let source = witness.source.as_str();
            let barrel = witness.barrel.path.as_str();
            let target = witness.target.path.as_str();
            let field = witness.import.name;
            if previous.is_some_and(|(path, range)| {
                if path == source {
                    range.start >= field.start || range.end > field.start
                } else {
                    package_context::js_compare(path, source).is_gt()
                }
            }) || source == barrel
                || source == target
                || barrel == target
            {
                return Err(TypeScriptProgramError::Identity);
            }
            previous = Some((source, field));
            let [consumer, transit, terminal] = [source, barrel, target]
                .map(|path| project_source(path, inventory, members, &reads));
            let (consumer, transit, terminal) = (consumer?, transit?, terminal?);
            let import = &witness.import;
            let reexport = &witness.barrel;
            let first = import_key(source, import.statement, import.module_literal);
            let second = import_key(barrel, reexport.statement, reexport.module_literal);
            let first_route = self.route(first, barrel)?;
            let second_route = self.route(second, target)?;
            let imports = match imports.entry(first) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    validate_selected_module(first_route, lookups, true, cancellation)?;
                    entry.insert(written_bindings(
                        &TypeScriptProgramDirectClassImport {
                            statement: import.statement,
                            module_literal: import.module_literal,
                            local: field,
                            imported: Some(field),
                        },
                        consumer,
                        &first_route.literal,
                        cancellation,
                    )?)
                }
            };
            let reexports = match reexports.entry(second) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    validate_selected_module(second_route, lookups, true, cancellation)?;
                    entry.insert(written_reexports(
                        reexport,
                        transit,
                        &second_route.literal,
                        cancellation,
                    )?)
                }
            };
            if imports.get(&(field.start, field.end)) != Some(&Some(field))
                || reexports.get(&(reexport.public.start, reexport.public.end))
                    != Some(&Some(reexport.remote))
                || umd_identifier(field, consumer)? != umd_identifier(reexport.public, transit)?
            {
                return Err(TypeScriptProgramError::Source);
            }
            validate_terminal(
                &witness.target,
                terminal,
                umd_identifier(reexport.remote, transit)?,
            )?;
        }
        Ok(())
    }
}

pub(super) fn written_reexports(
    reexport: &TypeScriptProgramExplicitInterfaceReexport,
    source: &str,
    module: &str,
    cancellation: &Cancellation,
) -> Result<WrittenBindings, TypeScriptProgramError> {
    let literal = source_range(reexport.module_literal, source)?;
    let head = source
        .get(reexport.statement.start..reexport.module_literal.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let tail = source
        .get(reexport.module_literal.end..reexport.statement.end)
        .ok_or(TypeScriptProgramError::Source)?;
    let plain = literal
        .strip_prefix(['\'', '"'])
        .and_then(|inner| inner.strip_suffix(['\'', '"']));
    if plain != Some(module) || !matches!(umd_trivia(tail, cancellation)?, "" | ";") {
        return Err(TypeScriptProgramError::Source);
    }
    let head = head
        .strip_prefix("export")
        .ok_or(TypeScriptProgramError::Source)?;
    let list = umd_trivia(head, cancellation)?
        .strip_prefix('{')
        .ok_or(TypeScriptProgramError::Source)?;
    let mut bindings = BTreeMap::new();
    let suffix = named_bindings(
        list,
        reexport.module_literal.start,
        &mut bindings,
        cancellation,
    )?;
    let after_from = suffix
        .strip_prefix("from")
        .ok_or(TypeScriptProgramError::Source)?;
    if !umd_trivia(after_from, cancellation)?.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(bindings)
}

fn validate_terminal(
    target: &TypeScriptProgramExplicitInterfaceTarget,
    source: &str,
    remote: &str,
) -> Result<(), TypeScriptProgramError> {
    let declaration = source_range(target.declaration, source)?;
    let name = umd_identifier(target.name, source)?;
    let prefix = source
        .get(target.declaration.start..target.name.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let suffix = source
        .get(target.name.end..target.declaration.end)
        .ok_or(TypeScriptProgramError::Source)?;
    // TypeScript interface headers allow type parameters and heritage clauses.
    // The native worker must prove the full extent of the selected Interface.
    if name != remote
        || prefix != "export interface "
        || !declaration.ends_with('}')
        || !suffix.starts_with(|ch: char| {
            ch.is_whitespace() || matches!(ch, '{' | '<' | '/' | '\u{feff}')
        })
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}
