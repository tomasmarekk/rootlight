//! Matches every compiler wildcard with the retained parser census before selecting the terminal Function.
use super::*;
use rootlight_adapters::typescript_program::TypeScriptProgramStarFunctionReexport as Row;

pub(super) struct Closure {
    pub(super) modules: Vec<SourceRef>,
    pub(super) routes: Vec<SourceRef>,
}

pub(super) fn rows<'a>(
    result: &'a TypeScriptProgramResult,
    cancel: &Cancellation,
) -> Result<Vec<&'a Row>, FirstSliceError> {
    let mut distinct = BTreeMap::new();
    for program in &result.programs {
        for row in program.star_function_reexports.iter().flatten() {
            check_cancellation(cancel)?;
            distinct
                .entry((&row.source, row.import.name.start))
                .or_insert(row);
        }
    }
    Ok(distinct.into_values().collect())
}

pub(super) fn add_boundaries<'a>(
    rows: &[&'a Row],
    points: &mut BTreeMap<&'a str, BTreeSet<usize>>,
) -> Result<(), FirstSliceError> {
    for row in rows {
        let mut add =
            |path: &'a str, ranges: &[TypeScriptProgramRange]| -> Result<(), FirstSliceError> {
                let part = points
                    .entry(
                        path.strip_prefix(PROJECT)
                            .ok_or(FirstSliceError::Identity)?,
                    )
                    .or_default();
                for r in ranges {
                    part.extend([r.start, r.end]);
                }
                Ok(())
            };
        add(&row.source, &[row.import.statement, row.import.name])?;
        for star in &row.barrel.stars {
            add(&row.barrel.path, &[star.statement, star.module_literal])?;
            if let Some(path) = &star.target {
                add(path, &[])?;
            }
        }
        let declared = row.target.declaration;
        for prefix in ["export ", "export declare "] {
            add(
                &row.target.path,
                &[
                    TypeScriptProgramRange {
                        start: declared
                            .start
                            .checked_add(prefix.len())
                            .ok_or(FirstSliceError::Identity)?,
                        end: declared.end,
                    },
                    row.target.name,
                ],
            )?;
        }
    }
    Ok(())
}

pub(super) fn site(
    row: &Row,
    input: &BTreeMap<&str, Source<'_>>,
    routes: &TypeScriptProjectRoutes<'_>,
    census: &BTreeMap<FileId, Option<TypeScriptExplicitNameRoutes<'_>>>,
) -> Option<Site> {
    let source = |path: &str| path.strip_prefix(PROJECT).and_then(|p| input.get(p));
    let client = source(&row.source)?;
    let barrel = source(&row.barrel.path)?;
    let leaf = source(&row.target.path)?;
    let name = client
        .text
        .get(row.import.name.start..row.import.name.end)?;
    let native = census.get(&barrel.snapshot.file())?.as_ref()?;
    if !matches!(
        native.select(name),
        TypeScriptExplicitNameSelection::NeedsStarClosure
    ) || native.stars()?.len() != row.barrel.stars.len()
    {
        return None;
    }
    let mut modules = Vec::new();
    let mut evidence = Vec::new();
    let mut selected = None;
    for (star, (statement, literal)) in row.barrel.stars.iter().zip(native.stars()?) {
        let mark = barrel.reference(star.statement)?;
        let text = barrel.reference(star.module_literal)?;
        if (mark.span(), text.span()) != (*statement, *literal) {
            return None;
        }
        if let Some(path) = &star.target {
            let branch = source(path)?;
            let (hash, inventory) = routes.get(&branch.snapshot.file())?;
            if *hash != branch.snapshot.content_hash()
                || inventory
                    .authored_exports()
                    .iter()
                    .any(|item| item.import.is_none())
            {
                return None;
            }
            modules.push(branch.full.clone());
            if path == &row.target.path {
                selected = Some(mark.clone());
            }
        }
        evidence.push(mark);
        evidence.push(text);
    }
    let mut declared = row.target.declaration;
    let head = leaf.text.get(declared.start..row.target.name.start)?;
    let prefix = match head {
        "export function " => "export ",
        "export declare function " => "export declare ",
        _ => return None,
    };
    declared.start = declared.start.checked_add(prefix.len())?;
    let export = selected?;
    Some(Site {
        proof: RouteEvidence::Wildcard(Closure {
            modules,
            routes: evidence,
        }),
        consumer: client.full.clone(),
        barrel: barrel.full.clone(),
        leaf: leaf.full.clone(),
        field: client.reference(row.import.name)?,
        import: client.reference(row.import.statement)?,
        public_field: export.clone(),
        remote_field: leaf.reference(row.target.name)?,
        export,
        declaration: leaf.reference(declared)?,
        definition: leaf.reference(row.target.name)?,
        public: name.to_owned(),
        remote: name.to_owned(),
    })
}
