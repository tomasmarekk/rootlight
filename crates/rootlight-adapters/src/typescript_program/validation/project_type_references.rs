//! Correlate authored type sites with program reads and complete, unanimous declaration sets.

use super::aliased_imports::project_source;
use super::*;

const MAX_USES: usize = 16_384;
const MAX_TARGETS: usize = 32;

fn validate_token(
    text: &str,
    span: TypeScriptProgramRange,
    spelling: &str,
) -> Result<(), TypeScriptProgramError> {
    if umd_identifier(span, text)? != spelling {
        return Err(TypeScriptProgramError::Source);
    }
    // An interior byte range that happens to spell a second identifier is not a token.
    for boundary in [
        text[..span.start].chars().next_back(),
        text[span.end..].chars().next(),
    ]
    .into_iter()
    .flatten()
    {
        let mut buffer = [0; 5];
        buffer[0] = b'a';
        let length = boundary.encode_utf8(&mut buffer[1..]).len() + 1;
        let token =
            std::str::from_utf8(&buffer[..length]).map_err(|_| TypeScriptProgramError::Source)?;
        if boundary == '\\'
            || rootlight_adapter_sdk::canonical_ecmascript_identifier(token, 5).is_some()
        {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}

pub(super) fn validate(
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let Some(table) = &program.project_type_references else {
        return Ok(());
    };
    if table.uses.is_empty()
        || table.declarations.is_empty()
        || program
            .configuration_diagnostics
            .as_ref()
            .is_none_or(|diagnostics| diagnostics.iter().any(|d| d.category == "error"))
    {
        return Err(TypeScriptProgramError::Source);
    }
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    let mut names = BTreeSet::new();
    for d in &table.declarations {
        cancellation.check()?;
        let text = project_source(&d.path, inventory, members, &reads)?;
        source_range(d.full, text)?;
        if !contains_range(d.full, d.name)
            || !names.insert((&d.path, d.name.start))
            || d.kind != TypeScriptProgramProjectTypeKind::TypeParameter
                && d.full.start >= d.name.start
        {
            return Err(TypeScriptProgramError::Source);
        }
        validate_token(text, d.name, &d.spelling)?;
    }
    let mut previous = None;
    let mut consumed = BTreeSet::new();
    for site in &table.uses {
        cancellation.check()?;
        let key = (site.source.as_str(), site.site.start);
        if previous.is_some_and(|prior| prior >= key)
            || site.targets.is_empty()
            || site.targets.len() > MAX_TARGETS
            || !site.targets.windows(2).all(|p| p[0] < p[1])
        {
            return Err(TypeScriptProgramError::Source);
        }
        previous = Some(key);
        let text = project_source(&site.source, inventory, members, &reads)?;
        validate_token(text, site.site, &site.spelling)?;
        let mut cross_file = false;
        for index in &site.targets {
            cancellation.check()?;
            let d = table
                .declarations
                .get(*index as usize)
                .ok_or(TypeScriptProgramError::Identity)?;
            cross_file |= d.path != site.source;
            consumed.insert(*index);
            if d.path == site.source && d.name == site.site {
                return Err(TypeScriptProgramError::Source);
            }
            if site.role == TypeScriptProgramProjectTypeRole::TypeUse
                && d.kind == TypeScriptProgramProjectTypeKind::Namespace
            {
                return Err(TypeScriptProgramError::Source);
            }
        }
        if !cross_file {
            return Err(TypeScriptProgramError::Source);
        }
    }
    if consumed.len() != table.declarations.len() {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}

pub(super) fn validate_agreement(
    programs: &[TypeScriptCapturedProgram],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut votes = BTreeMap::new();
    let mut membership = BTreeMap::<&str, usize>::new();
    let mut count = 0usize;
    for p in programs {
        let Some(table) = &p.project_type_references else {
            continue;
        };
        count = count
            .checked_add(table.uses.len())
            .filter(|total| *total <= MAX_USES)
            .ok_or(TypeScriptProgramError::Limit)?;
        if table.declarations.len() > table.uses.len().saturating_mul(MAX_TARGETS) {
            return Err(TypeScriptProgramError::Limit);
        }
        for u in &table.uses {
            cancellation.check()?;
            membership.entry(&u.source).or_default();
            if u.targets.len() > MAX_TARGETS {
                return Err(TypeScriptProgramError::Limit);
            }
            let mut selected = Vec::with_capacity(u.targets.len());
            for i in &u.targets {
                selected.push(
                    table
                        .declarations
                        .get(*i as usize)
                        .ok_or(TypeScriptProgramError::Identity)?,
                );
            }
            selected.sort_unstable_by_key(|d| (&d.path, d.name.start));
            let candidate = (u.site.end, u.role, &u.spelling, selected);
            let (prior, n) = votes
                .entry((&u.source, u.site.start))
                .or_insert_with(|| (candidate.clone(), 0));
            if *prior != candidate {
                return Err(TypeScriptProgramError::Identity);
            }
            *n += 1;
        }
    }
    if votes.is_empty() {
        return Ok(());
    }
    for p in programs {
        for m in &p.source_files {
            cancellation.check()?;
            if m.origin == TypeScriptProgramOrigin::Project
                && let Some(n) = membership.get_mut(m.path.as_str())
            {
                *n += 1;
            }
        }
    }
    if votes
        .into_iter()
        .any(|((source, _), (_, n))| membership[source.as_str()] != n)
    {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}
