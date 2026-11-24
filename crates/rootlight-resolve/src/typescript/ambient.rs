//! Projects incomplete Program observations for source-owned bare imports.
//! Declaration-file membership may support a written shell candidate, never
//! a physical selection, a default Function binding, or runtime loading.

use super::*;
use rootlight_ir::{CoverageStatus, EntityFlag, FactRef, decode_typescript_module_import_envelope};
use serde_json::Value;

const PROJECT: &str = "/__rootlight_project__/";
const NAME: &str = "typescript.ambient_external_module_name.definition";
const MAX_SITES: usize = 4096;

pub(super) type Modules<'a> = BTreeMap<(FileId, &'a str), Vec<&'a EntityRecord>>;
type RequestedShells = BTreeMap<(FileId, String), Vec<SourceSpan>>;

#[derive(Clone, Copy)]
enum ProgramObservation {
    Declared(FileId),
    Missing,
}

#[derive(Default)]
pub(super) struct Index<'a> {
    pub(super) sites: BTreeMap<SourceSpan, Partial<'a>>,
    pub(crate) parents: Vec<FactRef>,
    pub(crate) context: Vec<ContentHash>,
}

pub(crate) struct Partial<'a> {
    pub(crate) source: SourceRef,
    pub(crate) configurations: BTreeSet<SourceRef>,
    pub(crate) observed: BTreeSet<SourceRef>,
    pub(crate) candidate: Option<Shell<'a>>,
}

#[derive(Clone)]
pub(crate) struct Shell<'a> {
    pub(crate) entity: &'a EntityRecord,
    pub(crate) name: SourceRef,
    pub(crate) definition: FactId,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the retained compiler and native inventories have separate owners"
)]
pub(super) fn build<'a>(
    index: &mut TypeScriptIndex<'a>,
    files: &BTreeMap<FileId, &'a FileRecord>,
    provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
    occurrence_frame: (&[OccurrenceRecord], Option<&SourceOccurrences>),
    modules: &Modules<'a>,
    extensions: &[ExtensionEnvelope],
    preparation: &ExtensionPreparation,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    if preparation.chunks.is_empty() || index.imports.is_empty() {
        return Ok(());
    }
    let Some(capture) = preparation.capture(files, provenance, extensions, cancellation)? else {
        return Ok(());
    };
    let Some(json) = capture.json(cancellation)? else {
        return Ok(());
    };
    let Some(programs) = json.response["programs"].as_array() else {
        return Ok(());
    };
    let mut saw_declared = false;
    'screen: for program in programs {
        let Some(imports) = program["imports"].as_array() else {
            return Ok(());
        };
        for row in imports {
            cancellation.check()?;
            index.charge(1)?;
            if row.get("target").is_none()
                && row["compiler_import"] == true
                && row["literal"].as_str().is_some_and(bare_name)
                && row["symbol_declaration_files"]
                    .as_array()
                    .is_some_and(|files| files.len() == 1)
            {
                saw_declared = true;
                break 'screen;
            }
        }
    }
    if !saw_declared {
        return Ok(());
    }
    let inputs;
    let fallback;
    index.charge(
        files
            .len()
            .checked_mul(2)
            .ok_or(ResolutionError::CountOverflow)?,
    )?;
    let frame = if let Some(Some(admission)) = capture.alias_admission() {
        // The shared selector already paid for and authenticated every Program
        // lookup. Rebuild only the checked current input view, never its trace.
        let Some(current) = program::inputs(&json.request, files) else {
            return Ok(());
        };
        inputs = current;
        let Some(admitted) = admission.frame(json, &inputs) else {
            return Ok(());
        };
        admitted
    } else {
        let Some(work) = program::work(json) else {
            return Ok(());
        };
        index.charge(work)?;
        let Some(admitted) = program::Frame::build(json, files, cancellation)? else {
            return Ok(());
        };
        fallback = admitted;
        fallback.aliases()
    };
    cancellation.check()?;
    index.charge(frame.programs.len())?;
    let Some(trace) = json.lookups() else {
        return Ok(());
    };
    let mut matching = Vec::new();
    let mut observed_sites = BTreeSet::new();
    for program in &frame.programs {
        let Some(imports) = program.packet["imports"].as_array() else {
            return Ok(());
        };
        index.charge(imports.len())?;
        let mut rows = BTreeMap::new();
        for row in imports {
            cancellation.check()?;
            let Some((site, declared)) = site_row(row, index, files, &frame) else {
                continue;
            };
            if declared {
                observed_sites.insert(site);
                if observed_sites.len() > MAX_SITES {
                    return Ok(());
                }
            }
            rows.entry(site)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(row));
        }
        matching.push(rows);
    }
    if observed_sites.is_empty() {
        return Ok(());
    }
    let mut requested_shells = RequestedShells::new();
    for site in observed_sites {
        cancellation.check()?;
        let Some(envelope) = index.imports.get(&site).copied().flatten() else {
            continue;
        };
        let Some(source) = envelope.evidence.source.as_ref() else {
            continue;
        };
        let Ok(import) = decode_typescript_module_import_envelope(envelope) else {
            continue;
        };
        let mut observations = Vec::new();
        let mut configurations = BTreeSet::new();
        let mut missing_programs = Vec::new();
        for (program, rows) in frame.programs.iter().zip(&matching) {
            cancellation.check()?;
            index.charge(1)?;
            if !program.members.contains(&site.file()) {
                continue;
            }
            let mut observed = rows
                .get(&site)
                .copied()
                .flatten()
                .and_then(|row| admitted_row(row, site.file(), program, &frame, files));
            if let Some((_, range)) = &observed
                && !absent_probe(trace, range.clone(), index, cancellation)?
            {
                observed = None;
            }
            let observed = observed.map(|(observation, _)| observation);
            if matches!(observed, Some(ProgramObservation::Missing)) {
                missing_programs.push(program);
            }
            observations.push(observed);
            index.charge(program.configurations.len())?;
            configurations.extend(program.configurations.iter().cloned());
        }
        let Some(declared) = partial(&observations) else {
            continue;
        };
        let allowed = (declared.len() == 1)
            .then(|| declared.first().copied())
            .flatten()
            .filter(|file| {
                missing_programs
                    .iter()
                    .all(|program| !program.members.contains(file))
            });
        if let Some(file) = allowed
            && modules.contains_key(&(file, import.module.as_str()))
        {
            index.charge(1)?;
            requested_shells
                .entry((file, import.module))
                .or_default()
                .push(site);
        }
        let observed = declared
            .into_iter()
            .filter_map(|id| files.get(&id).and_then(|file| file.evidence.source.clone()))
            .collect();
        index.ambient.sites.insert(
            site,
            Partial {
                source: source.clone(),
                configurations,
                observed,
                candidate: None,
            },
        );
    }
    attach_shells(
        index,
        files,
        provenance,
        occurrence_frame,
        modules,
        &requested_shells,
        &frame,
        cancellation,
    )?;
    if index.ambient.sites.is_empty() {
        return Ok(());
    }
    index
        .ambient
        .parents
        .extend(capture.parents.iter().copied());
    index.ambient.context.extend([
        capture.provenance.build_context.digest(),
        capture.provenance.binary_digest,
    ]);
    Ok(())
}

fn site_row(
    row: &Value,
    index: &TypeScriptIndex<'_>,
    files: &BTreeMap<FileId, &FileRecord>,
    frame: &program::AliasFrame<'_, '_>,
) -> Option<(SourceSpan, bool)> {
    let (text, file) = frame.inputs.get(row["importer"].as_str()?)?;
    let file = files.get(file)?;
    let module = row["literal"].as_str().filter(|name| bare_name(name))?;
    let statement = utf8_span(row, "statement_start", "statement_end", text, file)?;
    let literal = utf8_span(row, "literal_start", "literal_end", text, file)?;
    let envelope = index.imports.get(&statement).copied().flatten()?;
    let native = decode_typescript_module_import_envelope(envelope).ok()?;
    if native.literal != literal
        || native.module != module
        || !current_source(envelope.evidence.source.as_ref()?, file)
    {
        return None;
    }
    let declared = match row["symbol_declaration_files"].as_array()?.as_slice() {
        [selected] if row.get("target").is_none() => selected
            .as_str()
            .and_then(|path| frame.inputs.get(path))
            .and_then(|(_, id)| files.get(id))
            .is_some_and(|file| file.language == "typescript" && declaration_file(&file.path)),
        _ => false,
    };
    Some((statement, declared))
}

fn admitted_row(
    row: &Value,
    importer: FileId,
    program: &program::AliasProgram<'_, '_>,
    frame: &program::AliasFrame<'_, '_>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<(ProgramObservation, std::ops::Range<usize>)> {
    if !program.valid
        || !program.reads.contains(&importer)
        || row["compiler_import"] != true
        || row["side_effect_only"] != false
        || row.get("target").is_some()
    {
        return None;
    }
    let start = number(&row["lookup_start"])?;
    let end = number(&row["lookup_end"])?;
    if start >= end
        || start < number(&program.packet["configuration_lookup_end"])?
        || end > number(&program.packet["lookup_end"])?
    {
        return None;
    }
    let observation = match row["symbol_declaration_files"].as_array()?.as_slice() {
        [] => Some(ProgramObservation::Missing),
        [selected] => {
            let (_, file) = frame.inputs.get(selected.as_str()?)?;
            let record = files.get(file)?;
            (record.language == "typescript"
                && declaration_file(&record.path)
                && program.members.contains(file)
                && program.reads.contains(file))
            .then_some(ProgramObservation::Declared(*file))
        }
        _ => None,
    }?;
    Some((observation, start..end))
}

fn absent_probe(
    trace: compiler::LookupTrace<'_>,
    range: std::ops::Range<usize>,
    index: &mut TypeScriptIndex<'_>,
    cancellation: &Cancellation,
) -> Result<bool, ResolutionError> {
    let Some(probes) = trace.range(range.start, range.end) else {
        return Ok(false);
    };
    for probe in probes {
        cancellation.check()?;
        index.charge(1)?;
        if probe["outcome"] == "known_absent" {
            return Ok(true);
        }
    }
    Ok(false)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the shell uses separate admitted source and occurrence frames"
)]
fn attach_shells<'a>(
    index: &mut TypeScriptIndex<'a>,
    files: &BTreeMap<FileId, &'a FileRecord>,
    provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
    (occurrences, prepared): (&[OccurrenceRecord], Option<&SourceOccurrences>),
    modules: &Modules<'a>,
    requested: &RequestedShells,
    frame: &program::AliasFrame<'_, '_>,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    if requested.is_empty() {
        return Ok(());
    }
    let mut fallback = BTreeMap::new();
    if prepared.is_none() {
        let mut targets = BTreeSet::new();
        for (file, name) in requested.keys() {
            cancellation.check()?;
            for entity in modules.get(&(*file, name.as_str())).into_iter().flatten() {
                index.charge(1)?;
                targets.insert(entity.id);
            }
        }
        if !targets.is_empty() {
            index.charge(occurrences.len())?;
            for row in occurrences {
                cancellation.check()?;
                if row.role == OccurrenceRole::Definition
                    && let rootlight_ir::OccurrenceTarget::Resolved { symbol } = row.target
                    && targets.contains(&symbol)
                {
                    fallback
                        .entry(symbol)
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some(row));
                }
            }
        }
    }
    for ((file, name), sites) in requested {
        cancellation.check()?;
        let mut selected = None;
        for entity in modules.get(&(*file, name.as_str())).into_iter().flatten() {
            cancellation.check()?;
            index.charge(1)?;
            let definition = match prepared {
                Some(prepared) => prepared.definition(entity.id, occurrences),
                None => fallback.get(&entity.id).copied().flatten(),
            };
            let Some(definition) = definition else {
                continue;
            };
            if let Some(shell) = shell(
                definition,
                entity,
                index,
                files,
                provenance,
                frame,
                cancellation,
            ) && selected.replace(shell).is_some()
            {
                selected = None;
                break;
            }
        }
        cancellation.check()?;
        if let Some(shell) = selected {
            for site in sites {
                cancellation.check()?;
                index.charge(1)?;
                index
                    .ambient
                    .sites
                    .get_mut(site)
                    .ok_or(ResolutionError::UnsupportedIdentityRemap)?
                    .candidate = Some(shell.clone());
            }
        }
    }
    Ok(())
}

// A missing row is untrusted input, while an admitted empty row is an observation.
fn partial(rows: &[Option<ProgramObservation>]) -> Option<BTreeSet<FileId>> {
    let mut selected = BTreeSet::new();
    let mut missing = false;
    for row in rows.iter().copied() {
        match row? {
            ProgramObservation::Declared(file) => {
                selected.insert(file);
            }
            ProgramObservation::Missing => missing = true,
        }
    }
    (missing && !selected.is_empty()).then_some(selected)
}

fn shell<'a>(
    definition: &OccurrenceRecord,
    entity: &'a EntityRecord,
    index: &TypeScriptIndex<'a>,
    files: &BTreeMap<FileId, &'a FileRecord>,
    provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
    frame: &program::AliasFrame<'_, '_>,
    cancellation: &Cancellation,
) -> Option<Shell<'a>> {
    if definition.role != OccurrenceRole::Definition
        || definition.syntax_kind != NAME
        || definition.target != (rootlight_ir::OccurrenceTarget::Resolved { symbol: entity.id })
    {
        return None;
    }
    let file = *files.get(&definition.file)?;
    let whole = entity.evidence.source.as_ref()?;
    let file_source = file.evidence.source.as_ref()?;
    let home = index.modules.get(&file.id).copied().flatten()?;
    let producer = provenance.get(&definition.provenance)?;
    if !declaration_file(&file.path)
        || !current_source(whole, file)
        || !current_source(&definition.source, file)
        || definition.repository != file.repository
        || definition.generation != file.generation
        || entity.repository != file.repository
        || entity.generation != file.generation
        || entity.kind != EntityKind::Module
        || entity.language != "typescript"
        || entity.flags.contains(&EntityFlag::Synthetic)
        || entity.provenance != definition.provenance
        || entity.container != Some(ContainerRef::Entity(home.id))
        || producer.language != "typescript"
        || producer.repository != file.repository
        || producer.generation != file.generation
        || !(producer.producer_kind == ProducerKind::Parser
            && producer.producer.name() == "rootlight-first-slice-treesitter"
            || producer.producer_kind == ProducerKind::Derivation
                && producer.producer.name() == "rootlight-project-semantics"
                && producer.rule.as_deref() == Some("rootlight.project-structural.v1"))
        || producer.input_sources.as_slice() != std::slice::from_ref(file_source)
        || producer.evidence_sources.as_slice() != std::slice::from_ref(file_source)
        || !rootlight_ir::derive_provenance_record_id(producer).is_ok_and(|id| id == producer.id)
        || !matches!(definition.evidence.source.as_ref(), Some(source) if source == whole || source == &definition.source)
        || whole.span().start_byte() >= definition.source.span().start_byte()
        || whole.span().end_byte() <= definition.source.span().end_byte()
    {
        return None;
    }
    let (text, id) = frame.inputs.get(&format!("{PROJECT}{}", file.path))?;
    let span = definition.source.span();
    let written =
        text.get(usize::try_from(span.start_byte()).ok()?..usize::try_from(span.end_byte()).ok()?)?;
    if *id != file.id
        || file.encoding != "utf-8"
        || u64::try_from(text.len()).ok()? != file.byte_length
        || written.len() > 4096
        || rootlight_ecmascript::decode_ecmascript_string_literal(written, cancellation)
            .ok()?
            .as_deref()
            != Some(entity.canonical_name.as_str())
    {
        return None;
    }
    Some(Shell {
        entity,
        name: definition.source.clone(),
        definition: definition.id,
    })
}

fn utf8_span(
    row: &Value,
    start: &str,
    end: &str,
    text: &str,
    file: &FileRecord,
) -> Option<SourceSpan> {
    let start = number(&row[start])?;
    let end = number(&row[end])?;
    text.get(start..end)?;
    if start >= end
        || file.encoding != "utf-8"
        || u64::try_from(text.len()).ok()? != file.byte_length
    {
        return None;
    }
    SourceSpan::new(
        file.id,
        u64::try_from(start).ok()?,
        u64::try_from(end).ok()?,
    )
    .ok()
}

fn number(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

pub(super) fn declaration_file(path: &str) -> bool {
    [".d.ts", ".d.mts", ".d.cts"]
        .into_iter()
        .any(|suffix| path.ends_with(suffix))
}

fn bare_name(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && !["./", "../", "/"]
            .into_iter()
            .any(|prefix| name.starts_with(prefix))
        && !matches!(name.as_bytes(), [drive, b':'] | [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
        && !name.contains(['*', '\\'])
        && !name.chars().any(char::is_control)
}

impl Partial<'_> {
    pub(super) fn outcome(&self) -> (ResolutionOutcome, Vec<CandidateExplanation>) {
        if let Some(shell) = &self.candidate {
            let symbol = shell.entity.id;
            let confidence =
                rootlight_ir::Confidence::new(500).expect("candidate confidence is valid");
            (
                ResolutionOutcome::Candidates {
                    symbols: vec![symbol],
                    total_count: 1,
                    completeness: CoverageStatus::Unknown,
                    confidence,
                },
                vec![CandidateExplanation {
                    symbol,
                    score: confidence,
                    positive_signals: vec![ResolutionSignal::SourceDeclaredModule],
                    penalties: Vec::new(),
                }],
            )
        } else {
            (
                ResolutionOutcome::Unresolved {
                    reason: UnresolvedReason::MissingDependency,
                    confidence: rootlight_ir::Confidence::new(0).expect("zero confidence is valid"),
                },
                Vec::new(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProgramObservation::{Declared, Missing};

    #[test]
    fn ambient_trace_charges_only_visited_probes_and_refuses_cancellation() {
        let cancellation = Cancellation::new();
        let capture = compiler::CaptureJson::parse(
            b"{}",
            br#"{"lookups":[{"outcome":"present"},{"outcome":"known_absent"},{"outcome":"present"}]}"#,
            &cancellation,
        ).unwrap().unwrap();
        let trace = capture.lookups().unwrap();
        let mut index = TypeScriptIndex::default();
        assert!(absent_probe(trace, 0..3, &mut index, &cancellation).unwrap());
        assert_eq!(index.preparation_work(), 2);
        assert!(!absent_probe(trace, 2..3, &mut index, &cancellation).unwrap());
        assert_eq!(index.preparation_work(), 3);
        assert!(!absent_probe(trace, 1..4, &mut index, &cancellation).unwrap());
        assert_eq!(index.preparation_work(), 3);
        cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(absent_probe(trace, 0..3, &mut index, &cancellation).is_err());
        assert_eq!(index.preparation_work(), 3);
    }

    #[test]
    fn ambient_partial_requires_observed_absence_beside_a_declaring_file() {
        let first = FileId::from_bytes([1; 20]);
        let other = FileId::from_bytes([2; 20]);
        assert_eq!(
            partial(&[Some(Declared(first)), Some(Missing)]),
            Some(BTreeSet::from([first]))
        );
        assert_eq!(
            partial(&[Some(Declared(first)), Some(Declared(other)), Some(Missing)]),
            Some(BTreeSet::from([first, other]))
        );
        assert_eq!(partial(&[Some(Declared(first)), None]), None);
        assert_eq!(partial(&[Some(Missing), Some(Missing)]), None);
        assert_eq!(
            partial(&[Some(Declared(first)), Some(Declared(first))]),
            None
        );
    }
}
