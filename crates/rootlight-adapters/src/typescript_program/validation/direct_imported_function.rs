//! Correlate direct Function observations with immutable source and lookup custody.
//! Declaration uniqueness, callable kind and write census come from the compiler.
//! Graph application must independently match exact native invocation and body spans.

use super::aliased_imports::{project_source, validate_selected_module};
use super::default_function::framing;
use super::direct_imported_class::{runtime_typescript, written_bindings};
use super::*;

const MAX_WITNESSES: usize = 4096;
const MAX_WORK: usize = 2_000_000;
type ByteRange = (usize, usize);
type ImportKey<'a> = (&'a str, ByteRange, ByteRange);

pub(super) struct Work(usize);

impl Work {
    pub(super) fn new(
        programs: &[TypeScriptCapturedProgram],
    ) -> Result<Self, TypeScriptProgramError> {
        programs.iter().try_fold(0_usize, |total, program| {
            total
                .checked_add(witnesses(program).len())
                .filter(|total| *total <= MAX_WITNESSES)
                .ok_or(TypeScriptProgramError::Limit)
        })?;
        Ok(Self(MAX_WORK))
    }

    fn charge(
        &mut self,
        units: usize,
        cancellation: &Cancellation,
    ) -> Result<(), TypeScriptProgramError> {
        cancellation.check()?;
        self.0 = self
            .0
            .checked_sub(units)
            .ok_or(TypeScriptProgramError::Limit)?;
        Ok(())
    }
}

fn witnesses(
    program: &TypeScriptCapturedProgram,
) -> &[TypeScriptProgramDirectImportedFunctionCall] {
    program
        .direct_imported_function_calls
        .as_deref()
        .unwrap_or_default()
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
            let (previous, count) = votes
                .entry((source, witness.callee.start))
                .or_insert((witness, 0_usize));
            if *previous != witness {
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

pub(super) fn validate_program(
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    work: &mut Work,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let witnesses = witnesses(program);
    if witnesses.is_empty() {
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
    let configuration_end = program
        .configuration_lookup_end
        .ok_or(TypeScriptProgramError::Lookup)?;
    let config = lookups
        .get(program.lookup_start..configuration_end)
        .ok_or(TypeScriptProgramError::Lookup)?;
    work.charge(config.len(), cancellation)?;
    for lookup in config {
        cancellation.check()?;
        if lookup.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Err(TypeScriptProgramError::Lookup);
        }
    }
    work.charge(
        program.lookup_end.saturating_sub(program.lookup_start),
        cancellation,
    )?;
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    let mut required = BTreeSet::new();
    for witness in witnesses {
        work.charge(1, cancellation)?;
        required.insert(import_key(witness));
    }
    let mut imports = BTreeMap::new();
    for row in &program.imports {
        work.charge(1, cancellation)?;
        let key = (
            row.importer.as_str(),
            (row.statement_start, row.statement_end),
            (row.literal_start, row.literal_end),
        );
        if required.contains(&key) && imports.insert(key, row).is_some() {
            return Err(TypeScriptProgramError::Identity);
        }
    }
    let mut parsed = BTreeMap::new();
    let mut traced = BTreeSet::new();
    let mut selected_targets = BTreeSet::new();
    let mut previous = None;
    for witness in witnesses {
        let source = witness.source.as_str();
        let provider = witness.target.path.as_str();
        let consumer = project_source(source, inventory, members, &reads)?;
        let definition = project_source(provider, inventory, members, &reads)?;
        if !runtime_typescript(source) || !runtime_typescript(provider) {
            return Err(TypeScriptProgramError::Source);
        }
        if previous.is_some_and(|(prior, end)| {
            if prior == source {
                end > witness.callee.start
            } else {
                package_context::js_compare(prior, source).is_gt()
            }
        }) {
            return Err(TypeScriptProgramError::Identity);
        }
        previous = Some((source, witness.callee.end));
        let key = import_key(witness);
        let row = imports.get(&key).ok_or(TypeScriptProgramError::Source)?;
        if row.compiler_import != Some(true)
            || row.side_effect_only != Some(false)
            || row.target.as_deref() != Some(provider)
            || !matches!(row.symbol_declaration_files.as_slice(), [path] if path == provider)
        {
            return Err(TypeScriptProgramError::Identity);
        }
        if row.lookup_start < configuration_end
            || row.lookup_start >= row.lookup_end
            || row.lookup_end > program.lookup_end
        {
            return Err(TypeScriptProgramError::Lookup);
        }
        if traced.insert((row.lookup_start, row.lookup_end, provider)) {
            work.charge(row.lookup_end - row.lookup_start, cancellation)?;
            validate_selected_module(row, lookups, true, cancellation)?;
        }
        let resolved = match parsed.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                work.charge(
                    source_range(witness.import.statement, consumer)?.len(),
                    cancellation,
                )?;
                entry.insert(written_bindings(
                    &witness.import,
                    consumer,
                    &row.literal,
                    cancellation,
                )?)
            }
        };
        if resolved.get(&byte_range(witness.import.local)) != Some(&witness.import.imported)
            || umd_identifier(witness.import.local, consumer)?
                != validate_call(witness, consumer, work, cancellation)?
        {
            return Err(TypeScriptProgramError::Source);
        }
        let exported = witness
            .import
            .imported
            .map_or(Ok("default"), |source| umd_identifier(source, consumer))?;
        let target = &witness.target;
        let key = (
            provider,
            byte_range(target.declaration),
            byte_range(target.name),
            byte_range(target.body),
            exported,
        );
        if selected_targets.insert(key) {
            validate_target(target, exported, definition, work, cancellation)?;
        }
    }
    Ok(())
}

fn byte_range(source: TypeScriptProgramRange) -> ByteRange {
    (source.start, source.end)
}

fn import_key(witness: &TypeScriptProgramDirectImportedFunctionCall) -> ImportKey<'_> {
    let import = &witness.import;
    (
        &witness.source,
        byte_range(import.statement),
        byte_range(import.module_literal),
    )
}

fn validate_call<'a>(
    witness: &TypeScriptProgramDirectImportedFunctionCall,
    text: &'a str,
    work: &mut Work,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    work.charge(source_range(witness.call, text)?.len(), cancellation)?;
    if witness.call.start != witness.callee.start
        || !contains_range(witness.call, witness.callee)
        || (witness.call.start < witness.import.statement.end
            && witness.import.statement.start < witness.call.end)
    {
        return Err(TypeScriptProgramError::Source);
    }
    let tail = text
        .get(witness.callee.end..witness.call.end)
        .ok_or(TypeScriptProgramError::Source)?;
    framing::direct_call_group(
        framing::after_type_arguments(tail, cancellation)?,
        '(',
        ')',
        cancellation,
    )?;
    umd_identifier(witness.callee, text)
}

fn validate_target(
    target: &TypeScriptProgramDirectFunctionTarget,
    exported: &str,
    text: &str,
    work: &mut Work,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    work.charge(source_range(target.declaration, text)?.len(), cancellation)?;
    let body = source_range(target.body, text)?;
    let name = umd_identifier(target.name, text)?;
    if !contains_range(target.declaration, target.name)
        || !contains_range(target.declaration, target.body)
        || target.name.end >= target.body.start
        || target.body.end != target.declaration.end
        || !body.starts_with('{')
        || !body.ends_with('}')
    {
        return Err(TypeScriptProgramError::Source);
    }
    let prefix = text
        .get(target.declaration.start..target.name.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let mut prefix = keyword_trivia(prefix, "export", cancellation)?;
    if exported == "default" {
        prefix = keyword_trivia(prefix, "default", cancellation)?;
    } else if name != exported {
        return Err(TypeScriptProgramError::Source);
    }
    if prefix.starts_with("async") {
        prefix = keyword_trivia(prefix, "async", cancellation)?;
    }
    let after_function = prefix
        .strip_prefix("function")
        .ok_or(TypeScriptProgramError::Source)?;
    let tail = umd_trivia(after_function, cancellation)?;
    if let Some(after_star) = tail.strip_prefix('*') {
        if !umd_trivia(after_star, cancellation)?.is_empty() {
            return Err(TypeScriptProgramError::Source);
        }
    } else if !tail.is_empty() || after_function.is_empty() {
        return Err(TypeScriptProgramError::Source);
    }
    let signature = text
        .get(target.name.end..target.body.start)
        .ok_or(TypeScriptProgramError::Source)?;
    framing::function_signature(signature, cancellation)?;
    framing::direct_call_group(body, '{', '}', cancellation)
}
