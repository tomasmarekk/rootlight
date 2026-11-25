//! Correlate default-function routes with the current compiler request and lookup trace.
//! The compiler observes binding stability. Native resolution must still join a
//! validated site to its current CallSite and the terminal Function and Definition.

use super::aliased_imports::{project_source, validate_selected_module};
use super::direct_imported_class::{
    runtime_typescript, validate_written_construction, written_bindings,
};
use super::*;

pub(super) mod framing;

const MAX_SITES: usize = 4096;
const MAX_HOPS: usize = 12;
const MAX_WRAPPERS: usize = 16;
const MAX_WORK: usize = 2_000_000;

pub(super) struct Work(usize);

impl Work {
    pub(super) fn new(
        programs: &[TypeScriptCapturedProgram],
    ) -> Result<Self, TypeScriptProgramError> {
        let mut count = 0_usize;
        for program in programs {
            if let Some(section) = &program.default_function_constructions {
                if section.routes.len() > section.sites.len() {
                    return Err(TypeScriptProgramError::Limit);
                }
                count = count
                    .checked_add(section.sites.len())
                    .filter(|count| *count <= MAX_SITES)
                    .ok_or(TypeScriptProgramError::Limit)?;
            }
        }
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

    fn span(
        &mut self,
        span: TypeScriptProgramRange,
        cancellation: &Cancellation,
    ) -> Result<(), TypeScriptProgramError> {
        let bytes = span
            .end
            .checked_sub(span.start)
            .ok_or(TypeScriptProgramError::Source)?;
        self.charge(bytes.max(1), cancellation)
    }
}

pub(super) fn validate_agreement(
    programs: &[TypeScriptCapturedProgram],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut votes = BTreeMap::new();
    let mut applicable = BTreeMap::<&str, usize>::new();
    for program in programs {
        let Some(section) = &program.default_function_constructions else {
            continue;
        };
        for site in &section.sites {
            cancellation.check()?;
            let source = site.source.as_str();
            applicable.entry(source).or_default();
            let route = section
                .routes
                .get(site.route)
                .ok_or(TypeScriptProgramError::Identity)?;
            let (prior_site, prior_route, count) = votes
                .entry((source, site.callee.start))
                .or_insert((site, route, 0_usize));
            if prior_site.construction != site.construction
                || prior_site.callee != site.callee
                || prior_site.import != site.import
                || *prior_route != route
            {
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
        .any(|((source, _), (_, _, count))| applicable.get(source) != Some(&count))
    {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}

type ImportKey<'a> = (&'a str, usize, usize, usize, usize);
type TraceKey<'a> = (usize, usize, &'a str);

struct Program<'a, 'request> {
    imports: BTreeMap<ImportKey<'a>, Option<&'a TypeScriptProgramImport>>,
    validated_imports: BTreeMap<(ImportKey<'a>, usize, usize), (&'a str, &'request str)>,
    validated_traces: BTreeSet<TraceKey<'a>>,
    members: &'a BTreeSet<&'a str>,
    inventory: &'a Inventory<'request>,
    lookups: &'a [TypeScriptProgramLookup],
    reads: BTreeSet<&'a str>,
    configuration_end: usize,
    lookup_end: usize,
    work: &'a mut Work,
    cancellation: &'a Cancellation,
}

impl<'a, 'request> Program<'a, 'request> {
    fn source(&self, path: &str) -> Result<&'request str, TypeScriptProgramError> {
        if !runtime_typescript(path) {
            return Err(TypeScriptProgramError::Source);
        }
        project_source(path, self.inventory, self.members, &self.reads)
    }

    fn import(
        &mut self,
        path: &'a str,
        witness: TypeScriptProgramDefaultFunctionImport,
        expected: &'a str,
    ) -> Result<&'request str, TypeScriptProgramError> {
        let key = (
            path,
            witness.statement.start,
            witness.statement.end,
            witness.module_literal.start,
            witness.module_literal.end,
        );
        let local = (key, witness.local.start, witness.local.end);
        if let Some((target, name)) = self.validated_imports.get(&local) {
            return (*target == expected)
                .then_some(*name)
                .ok_or(TypeScriptProgramError::Identity);
        }
        let observed = self
            .imports
            .get(&key)
            .copied()
            .flatten()
            .ok_or(TypeScriptProgramError::Source)?;
        if observed.compiler_import != Some(true)
            || observed.side_effect_only != Some(false)
            || observed.target.as_deref() != Some(expected)
            || !matches!(observed.symbol_declaration_files.as_slice(), [target] if target == expected)
        {
            return Err(TypeScriptProgramError::Identity);
        }
        if observed.lookup_start < self.configuration_end
            || observed.lookup_start >= observed.lookup_end
            || observed.lookup_end > self.lookup_end
        {
            return Err(TypeScriptProgramError::Lookup);
        }
        if self
            .validated_traces
            .insert((observed.lookup_start, observed.lookup_end, expected))
        {
            self.work.charge(
                observed.lookup_end - observed.lookup_start,
                self.cancellation,
            )?;
            validate_selected_module(observed, self.lookups, true, self.cancellation)?;
        }
        let text = self.source(path)?;
        self.work.span(witness.statement, self.cancellation)?;
        let written = written_bindings(
            &TypeScriptProgramDirectClassImport {
                statement: witness.statement,
                module_literal: witness.module_literal,
                local: witness.local,
                imported: None,
            },
            text,
            &observed.literal,
            self.cancellation,
        )?;
        if written.get(&(witness.local.start, witness.local.end)) != Some(&None) {
            return Err(TypeScriptProgramError::Source);
        }
        let name = umd_identifier(witness.local, text)?;
        self.validated_imports.insert(local, (expected, name));
        Ok(name)
    }

    fn route(
        &mut self,
        route: &'a TypeScriptProgramDefaultFunctionRoute,
    ) -> Result<(), TypeScriptProgramError> {
        if route.hops.len() > MAX_HOPS {
            return Err(TypeScriptProgramError::Limit);
        }
        let mut seen = BTreeSet::new();
        for (index, hop) in route.hops.iter().enumerate() {
            if !seen.insert(hop.path.as_str()) {
                return Err(TypeScriptProgramError::Identity);
            }
            if hop.wrappers.len() > MAX_WRAPPERS {
                return Err(TypeScriptProgramError::Limit);
            }
            let text = self.source(&hop.path)?;
            self.work.span(hop.assignment, self.cancellation)?;
            framing::assignment(hop, text, self.cancellation)?;
            match (route.hops.get(index + 1), hop.import, hop.target.as_deref()) {
                (Some(next), Some(import), Some(target)) if target == next.path => {
                    if overlaps(import.statement, hop.assignment)
                        || self.import(&hop.path, import, target)? != hop.name
                    {
                        return Err(TypeScriptProgramError::Source);
                    }
                }
                (None, None, None)
                    if hop.path == route.target.path && hop.name == route.target.name =>
                {
                    self.work
                        .span(route.target.declaration, self.cancellation)?;
                    if overlaps(hop.assignment, route.target.declaration) {
                        return Err(TypeScriptProgramError::Source);
                    }
                    framing::function(&route.target, text, self.cancellation)?;
                }
                _ => return Err(TypeScriptProgramError::Identity),
            }
        }
        Ok(())
    }
}

fn overlaps(left: TypeScriptProgramRange, right: TypeScriptProgramRange) -> bool {
    left.start < right.end && right.start < left.end
}

pub(super) fn validate_program(
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    work: &mut Work,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let Some(section) = &program.default_function_constructions else {
        return Ok(());
    };
    if section.sites.is_empty() && section.routes.is_empty() {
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
    let trace = lookups
        .get(program.lookup_start..program.lookup_end)
        .ok_or(TypeScriptProgramError::Lookup)?;
    work.charge(trace.len(), cancellation)?;
    for lookup in trace {
        cancellation.check()?;
        if lookup.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Err(TypeScriptProgramError::Lookup);
        }
    }
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    let mut imports = BTreeMap::new();
    for import in &program.imports {
        work.charge(1, cancellation)?;
        let key = (
            import.importer.as_str(),
            import.statement_start,
            import.statement_end,
            import.literal_start,
            import.literal_end,
        );
        imports
            .entry(key)
            .and_modify(|entry| *entry = None)
            .or_insert(Some(import));
    }
    let mut frame = Program {
        imports,
        validated_imports: BTreeMap::new(),
        validated_traces: BTreeSet::new(),
        members,
        inventory,
        lookups,
        reads,
        configuration_end,
        lookup_end: program.lookup_end,
        work,
        cancellation,
    };
    let mut route_entries = BTreeSet::new();
    for route in &section.routes {
        let first = route.hops.first().ok_or(TypeScriptProgramError::Source)?;
        if !route_entries.insert(first.path.as_str()) {
            return Err(TypeScriptProgramError::Identity);
        }
        frame.route(route)?;
    }
    let mut next_route = 0;
    let mut previous: Option<(&str, usize)> = None;
    for site in &section.sites {
        cancellation.check()?;
        let path = site.source.as_str();
        if previous.is_some_and(|(prior, end)| {
            if prior == path {
                end > site.callee.start
            } else {
                package_context::js_compare(prior, path).is_gt()
            }
        }) || site.route > next_route
        {
            return Err(TypeScriptProgramError::Identity);
        }
        previous = Some((path, site.callee.end));
        if site.route == next_route {
            next_route += 1;
        }
        let route = section
            .routes
            .get(site.route)
            .ok_or(TypeScriptProgramError::Identity)?;
        let name = frame.import(path, site.import, &route.hops[0].path)?;
        let text = frame.source(path)?;
        frame.work.span(site.construction, cancellation)?;
        if overlaps(site.construction, site.import.statement)
            || name
                != validate_written_construction(
                    site.construction,
                    site.callee,
                    text,
                    cancellation,
                )?
        {
            return Err(TypeScriptProgramError::Source);
        }
    }
    if next_route != section.routes.len() {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}
