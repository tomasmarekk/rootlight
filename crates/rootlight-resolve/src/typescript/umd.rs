//! Exact UMD type members join one native TypeUse to its written TypeAlias.
//! Every applicable Program must agree after complete lookup admission. Runtime
//! namespace values and the separate qualifier Reference gain no authority here.

use super::*;
use rootlight_ir::{FactRef, NormalizedIrDocument, OccurrenceTarget, SourceRef};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use super::{property::package_context, umd_constructor_alias::NativeSites};

pub(crate) const USE: &str = "typescript.type_member_name.reference";
pub(crate) const RULE: &str = "typescript-compiler-umd-type-v1.host-selected-programs";
const PROJECT: &str = "/__rootlight_project__/";
pub(super) const MAX_PROOFS: usize = 4096;

pub(crate) struct Proof {
    pub(crate) ordinal: usize,
    pub(crate) occurrence: OccurrenceRecord,
    pub(crate) target: EntityRecord,
    pub(crate) target_definition: OccurrenceRecord,
    pub(crate) compiler: ProvenanceRecord,
    pub(crate) full: SourceRef,
    pub(crate) sources: Vec<SourceRef>,
    pub(crate) parents: Vec<FactRef>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Range {
    pub(super) start: usize,
    pub(super) end: usize,
}

impl Range {
    pub(super) fn get(self, text: &str) -> Option<&str> {
        text.get(self.start..self.end)
    }
    pub(super) fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.start < other.end && other.end <= self.end
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Declaration {
    pub(super) declaration: Range,
    pub(super) name: Range,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding<'a> {
    source: &'a str,
    qualified: Range,
    qualifier: Range,
    member: Range,
    name: &'a str,
    target_path: &'a str,
    target: Declaration,
    namespace: Declaration,
    export_assignment: Declaration,
    global_alias: Declaration,
}

struct ProgramFrame<'a> {
    packet: &'a Value,
    members: BTreeSet<FileId>,
    reads: BTreeSet<FileId>,
    valid: bool,
    configurations: Vec<SourceRef>,
}

/// A binding family's rows and the shared admission evidence for one Program.
pub(super) struct Program<'a, Row> {
    pub(super) members: &'a BTreeSet<FileId>,
    pub(super) valid: bool,
    pub(super) configurations: &'a [SourceRef],
    pub(super) observations: BTreeMap<SourceSpan, Option<Row>>,
}

type Sites<'a> = BTreeMap<SourceSpan, Option<(usize, &'a OccurrenceRecord)>>;

/// Shared source inventory and admitted Program metadata before any proof is applied.
pub(super) struct ObservationFrame<'a> {
    pub(super) inputs: BTreeMap<String, (&'a str, FileId)>,
    pub(super) definitions: BTreeMap<SymbolId, Option<&'a OccurrenceRecord>>,
    pub(super) export_sites: Sites<'a>,
    pub(super) constructor_sites: NativeSites<'a>,
    type_sites: Sites<'a>,
    pub(super) related: BTreeSet<FactId>,
    programs: Vec<ProgramFrame<'a>>,
}

impl<'a> ObservationFrame<'a> {
    /// Checks each Program's input witnesses and takes one native occurrence census.
    pub(super) fn build(
        document: &'a NormalizedIrDocument,
        frame: &super::SelectionFrame<'_>,
        capture: &super::compiler::Capture,
        json: &'a super::compiler::CaptureJson,
        [include_umd, include_export, include_constructor]: [bool; 3],
        cancellation: &Cancellation,
    ) -> Result<Option<Self>, ResolutionError> {
        frame.check(document)?;
        if capture.provenance.repository != document.repository
            || capture.provenance.generation != document.generation
            || !header(json, capture)
        {
            return Ok(None);
        }
        let Some(inputs) = inputs(&json.request, &frame.files) else {
            return Ok(None);
        };
        let Some(programs) = program_frames(json, &inputs, &frame.files, cancellation)? else {
            return Ok(None);
        };
        let mut definitions = BTreeMap::new();
        let mut type_sites = BTreeMap::new();
        let mut export_sites = BTreeMap::new();
        let mut constructor_sites = NativeSites::default();
        for (ordinal, occurrence) in document.occurrences.iter().enumerate() {
            cancellation.check()?;
            if occurrence.role == OccurrenceRole::Definition
                && let OccurrenceTarget::Resolved { symbol } = occurrence.target
            {
                unique(&mut definitions, symbol, occurrence);
            }
            if include_umd && is_site(occurrence) {
                unique(
                    &mut type_sites,
                    occurrence.source.span(),
                    (ordinal, occurrence),
                );
            }
            if include_export
                && super::export_equals::is_site(occurrence)
                && matches!(
                    &occurrence.target,
                    OccurrenceTarget::Candidates {
                        symbols,
                        total_count: 2,
                        completeness: rootlight_ir::CoverageStatus::Complete,
                    } if symbols.len() == 2
                )
            {
                unique(
                    &mut export_sites,
                    occurrence.source.span(),
                    (ordinal, occurrence),
                );
            }
            if include_constructor {
                constructor_sites.observe(ordinal, occurrence);
            }
        }
        let mut related = BTreeSet::new();
        if include_umd || include_constructor {
            for relation in &document.relations {
                cancellation.check()?;
                for endpoint in [relation.subject, relation.object] {
                    if let RelationEndpoint::Occurrence(id) = endpoint {
                        related.insert(id);
                    }
                }
            }
        }
        Ok(Some(Self {
            inputs,
            definitions,
            export_sites,
            constructor_sites,
            type_sites,
            related,
            programs,
        }))
    }

    /// Decodes one family's rows without changing another family's Program authority.
    pub(super) fn programs<Row>(
        &self,
        field: &str,
        decode: impl Fn(&'a Value) -> Option<Row>,
        row_sites: impl Fn(&Row) -> Option<(SourceSpan, FileId)>,
        cancellation: &Cancellation,
    ) -> Result<Option<Vec<Program<'_, Row>>>, ResolutionError> {
        let mut programs = Vec::new();
        for program in &self.programs {
            cancellation.check()?;
            let mut valid = program.valid;
            let mut observations = BTreeMap::new();
            if let Some(rows) = program.packet.get(field) {
                let Some(rows) = rows.as_array().filter(|rows| rows.len() <= MAX_PROOFS) else {
                    return Ok(None);
                };
                for value in rows {
                    cancellation.check()?;
                    let Some(row) = decode(value) else {
                        return Ok(None);
                    };
                    let Some((site, target)) = row_sites(&row) else {
                        return Ok(None);
                    };
                    if !program.members.contains(&site.file())
                        || !program.members.contains(&target)
                        || !program.reads.contains(&site.file())
                        || !program.reads.contains(&target)
                    {
                        valid = false;
                    }
                    unique(&mut observations, site, row);
                }
            }
            programs.push(Program {
                members: &program.members,
                valid,
                configurations: &program.configurations,
                observations,
            });
        }
        Ok(Some(programs))
    }
}

pub(crate) fn is_site(occurrence: &OccurrenceRecord) -> bool {
    occurrence.role == OccurrenceRole::TypeUse && occurrence.syntax_kind == USE
}

/// The common frame is charged once, while each admitted family pays for its rows.
#[derive(Clone, Copy, Default)]
pub(super) struct ObservationWork {
    pub(super) common: usize,
    pub(super) rows: usize,
}

/// Estimates work for UMD type rows after reserving capture packet decoding.
pub(super) fn selection_work(
    document: &NormalizedIrDocument,
    capture: &super::compiler::Capture,
    json: &super::compiler::CaptureJson,
) -> Option<ObservationWork> {
    observation_work(document, capture, json, "umd_type_bindings", |value| {
        range_work(binding(value)?)
    })
}

/// Accounts for the shared census and lookup admission separately from one family.
pub(super) fn observation_work(
    document: &NormalizedIrDocument,
    capture: &super::compiler::Capture,
    json: &super::compiler::CaptureJson,
    field: &str,
    row_work: impl Fn(&Value) -> Option<usize>,
) -> Option<ObservationWork> {
    let request = &json.request;
    let programs = json.response["programs"]
        .as_array()
        .filter(|rows| rows.len() <= 16)?;
    let active = programs
        .iter()
        .try_fold(false, |active, program| match program.get(field) {
            Some(rows) => Some(active || !rows.as_array()?.is_empty()),
            None => Some(active),
        })?;
    if !active {
        return Some(ObservationWork::default());
    }
    // Capture admission retains every chunk alongside the single compiler producer.
    let chunks = capture.parents.len().checked_sub(1)?;
    let retained = document.files.len().checked_mul(2)?.checked_add(chunks)?;
    let lookups = json.lookups()?;
    let mut common = document
        .files
        .len()
        .checked_add(document.entities.len())?
        .checked_add(document.provenance.len())?
        .checked_add(document.occurrences.len())?
        .checked_add(document.relations.len())?
        .checked_add(document.extensions.len())?
        .checked_add(request["libraries"].as_array()?.len())?
        .checked_add(package_context::work(request)?)?;
    let mut rows = 0usize;
    for program in programs {
        let start = usize::try_from(program["lookup_start"].as_u64()?).ok()?;
        let end = usize::try_from(program["lookup_end"].as_u64()?).ok()?;
        if let Some(values) = program.get(field) {
            for value in values.as_array().filter(|rows| rows.len() <= MAX_PROOFS)? {
                rows = rows
                    .checked_add(16)?
                    .checked_add(retained)?
                    .checked_add(row_work(value)?)?;
            }
        }
        common = common
            .checked_add(end.checked_sub(start).filter(|_| end <= lookups.len())?)?
            .checked_add(
                program["source_files"]
                    .as_array()
                    .filter(|rows| rows.len() <= 8192)?
                    .len(),
            )?;
    }
    Some(ObservationWork { common, rows })
}

/// Selects owned plans after the caller has atomically reserved selection_work.
/// No document vector is mutated until all borrowed frame users have returned.
pub(super) fn select_with_frame(
    document: &NormalizedIrDocument,
    frame: &super::SelectionFrame<'_>,
    capture: &super::compiler::Capture,
    observations: &ObservationFrame<'_>,
    cancellation: &Cancellation,
) -> Result<Vec<Proof>, ResolutionError> {
    let inputs = &observations.inputs;
    let Some(programs) = observations.programs(
        "umd_type_bindings",
        binding,
        |row| {
            let member = physical(row.member, row.source, inputs, &frame.files)?;
            let target = physical(row.target.name, row.target_path, inputs, &frame.files)?;
            Some((member.span(), target.span().file()))
        },
        cancellation,
    )?
    else {
        return Ok(Vec::new());
    };
    let mut targets = BTreeMap::new();
    let mut namespaces = BTreeMap::new();
    for entity in &document.entities {
        cancellation.check()?;
        if !native(entity.provenance, document, frame)
            || entity.language != "typescript"
            || entity.repository != document.repository
            || entity.generation != document.generation
            || entity.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
        {
            continue;
        }
        let Some(definition) = observations.definitions.get(&entity.id).copied().flatten() else {
            continue;
        };
        if !own_definition(entity, definition, &frame.files) {
            continue;
        }
        match entity.kind {
            EntityKind::TypeAlias => {
                unique(&mut targets, definition.source.span(), (entity, definition))
            }
            EntityKind::Namespace => unique(
                &mut namespaces,
                definition.source.span(),
                (entity, definition),
            ),
            _ => {}
        }
    }
    let mut observed = BTreeMap::new();
    for program in &programs {
        for (&span, row) in &program.observations {
            cancellation.check()?;
            if let Some(row) = row {
                observed.entry(span).or_insert(*row);
            }
        }
    }
    let mut output = Vec::new();
    for (span, row) in observed {
        cancellation.check()?;
        if output.len() == MAX_PROOFS {
            break;
        }
        let Some((ordinal, occurrence)) = observations.type_sites.get(&span).copied().flatten()
        else {
            continue;
        };
        if observations.related.contains(&occurrence.id)
            || !native(occurrence.provenance, document, frame)
            || occurrence.repository != document.repository
            || occurrence.generation != document.generation
            || occurrence.file != span.file()
            || !current(&occurrence.source, &frame.files)
            || occurrence.evidence.source.as_ref() != Some(&occurrence.source)
            || occurrence.target
                != (OccurrenceTarget::Unresolved {
                    text_hash: occurrence.syntactic_text_hash,
                })
            || occurrence.syntactic_text_hash != rootlight_ids::content_hash(row.name.as_bytes())
            || occurrence
                .enclosing
                .is_some_and(|id| !frame.entities.contains_key(&id))
        {
            continue;
        }
        let Some(target_name) = physical(row.target.name, row.target_path, inputs, &frame.files)
        else {
            continue;
        };
        let Some(namespace_name) =
            physical(row.namespace.name, row.target_path, inputs, &frame.files)
        else {
            continue;
        };
        let Some((target, target_definition)) = targets.get(&target_name.span()).copied().flatten()
        else {
            continue;
        };
        let Some((namespace, namespace_definition)) =
            namespaces.get(&namespace_name.span()).copied().flatten()
        else {
            continue;
        };
        let Some(ContainerRef::Entity(module)) = namespace.container else {
            continue;
        };
        if !frame.entities.get(&module).is_some_and(|entity| {
            entity.kind == EntityKind::Module
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == namespace_name.span().file())
        }) {
            continue;
        }
        if target.canonical_name != row.name
            || target.container != Some(ContainerRef::Entity(namespace.id))
            || target_definition.source != target_name
            || namespace_definition.source != namespace_name
            || !declaration_geometry(
                target,
                row.target,
                row.target_path,
                inputs,
                &frame.files,
                &["", "export"],
            )
            || !declaration_geometry(
                namespace,
                row.namespace,
                row.target_path,
                inputs,
                &frame.files,
                &["", "declare", "export", "export declare"],
            )
        {
            continue;
        }
        let Some(mut sources) =
            syntax_sources(row, namespace.canonical_name.as_str(), inputs, &frame.files)
        else {
            continue;
        };
        let mut applicable = 0;
        let mut agreed = true;
        for program in programs
            .iter()
            .filter(|program| program.members.contains(&span.file()))
        {
            cancellation.check()?;
            applicable += 1;
            if !program.valid
                || !program.members.contains(&target_name.span().file())
                || program.observations.get(&span).copied().flatten() != Some(row)
            {
                agreed = false;
                break;
            }
            sources.extend(program.configurations.iter().cloned());
        }
        if !agreed || applicable == 0 {
            continue;
        }
        let Some(full) = physical(row.qualified, row.source, inputs, &frame.files) else {
            continue;
        };
        sources.extend([
            occurrence.source.clone(),
            target_definition.source.clone(),
            namespace_definition.source.clone(),
        ]);
        sources.extend(target.evidence.source.iter().cloned());
        sources.extend(namespace.evidence.source.iter().cloned());
        sources.sort_unstable();
        sources.dedup();
        let mut parents = capture.parents.iter().copied().collect::<Vec<_>>();
        parents.extend([
            FactRef::File(span.file()),
            FactRef::File(target_name.span().file()),
            FactRef::Fact(occurrence.provenance),
            FactRef::Fact(target_definition.id),
            FactRef::Fact(namespace_definition.id),
            FactRef::Entity(target.id),
            FactRef::Entity(namespace.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        output
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        output.push(Proof {
            ordinal,
            occurrence: occurrence.clone(),
            target: target.clone(),
            target_definition: target_definition.clone(),
            compiler: capture.provenance.clone(),
            full,
            sources,
            parents,
        });
    }
    cancellation.check()?;
    Ok(output)
}

pub(super) fn unique<K: Ord, V>(map: &mut BTreeMap<K, Option<V>>, key: K, value: V) {
    map.entry(key)
        .and_modify(|row| *row = None)
        .or_insert(Some(value));
}

pub(super) fn header(
    json: &super::compiler::CaptureJson,
    capture: &super::compiler::Capture,
) -> bool {
    let (request, response) = (&json.request, &json.response);
    request["schema"] == "rootlight.typescript_program_request/1"
        && response["schema"] == "rootlight.typescript_program_result/1"
        && request["request_id"] == response["request_id"]
        && response["scope"] == "compiler_program_only"
        && request["compiler"]["version"] == "4.9.5"
        && response["compiler_version"] == "4.9.5"
        && request["compiler"]["bundle_digest"] == response["bundle_digest"]
        && request["compiler"]["bundle_digest"]
            == capture
                .provenance
                .binary_digest
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
}

pub(super) fn inputs<'a>(
    request: &'a Value,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<BTreeMap<String, (&'a str, FileId)>> {
    let rows = request["sources"]
        .as_array()
        .filter(|rows| rows.len() == files.len())?;
    let paths = files
        .values()
        .map(|file| (file.path.as_str(), *file))
        .collect::<BTreeMap<_, _>>();
    let mut inputs = BTreeMap::new();
    for row in rows {
        let path = row["path"].as_str()?;
        let file = paths.get(path)?;
        if row["file_id"] != file.id.to_string()
            || row["content_hash"] != file.content_hash.to_string()
            || inputs
                .insert(format!("{PROJECT}{path}"), (row["text"].as_str()?, file.id))
                .is_some()
        {
            return None;
        }
    }
    Some(inputs)
}

fn program_frames<'a>(
    json: &'a super::compiler::CaptureJson,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<Vec<ProgramFrame<'a>>>, ResolutionError> {
    let (request, response) = (&json.request, &json.response);
    let Some(rows) = response["programs"]
        .as_array()
        .filter(|rows| rows.len() <= 16)
    else {
        return Ok(None);
    };
    let Some(trace) = json.lookups() else {
        return Ok(None);
    };
    let Some(libs) = request["libraries"]
        .as_array()
        .filter(|rows| rows.len() <= 512)
    else {
        return Ok(None);
    };
    let mut libraries = BTreeMap::new();
    for library in libs {
        let Some(path) = library["path"].as_str() else {
            return Ok(None);
        };
        let Some(hash) = library["content_hash"].as_str() else {
            return Ok(None);
        };
        if libraries
            .insert(format!("/__rootlight_tool__/{path}"), hash)
            .is_some()
        {
            return Ok(None);
        }
    }
    let Some(package) =
        package_context::Context::new(request, response, inputs, &libraries, cancellation)?
    else {
        return Ok(None);
    };
    let Some(requested) = request["profiles"]
        .as_array()
        .filter(|rows| rows.len() <= 16)
    else {
        return Ok(None);
    };
    let mut ids = BTreeSet::new();
    let mut output = Vec::new();
    for program in rows {
        cancellation.check()?;
        let Some(id) = program["id"].as_str().filter(|id| ids.insert(*id)) else {
            return Ok(None);
        };
        let Some(member_rows) = program["source_files"]
            .as_array()
            .filter(|rows| rows.len() <= 8192)
        else {
            return Ok(None);
        };
        let mut members = BTreeSet::new();
        let mut external = BTreeSet::new();
        for member in member_rows {
            cancellation.check()?;
            let Some(path) = member["path"].as_str() else {
                return Ok(None);
            };
            if member["origin"] == "project" {
                let Some((_, file)) = inputs.get(path) else {
                    return Ok(None);
                };
                if member["file_id"] != file.to_string()
                    || member["content_hash"] != files[file].content_hash.to_string()
                    || !members.insert(*file)
                {
                    return Ok(None);
                }
            } else if member["origin"] == "compiler_library" {
                if !libraries
                    .get(path)
                    .is_some_and(|hash| member["content_hash"] == *hash)
                {
                    return Ok(None);
                }
            } else if member["origin"] == "package_context" {
                if !package.member(member) || !external.insert(path) {
                    return Ok(None);
                }
            } else {
                return Ok(None);
            }
        }
        let Some(start) = number(&program["lookup_start"]) else {
            return Ok(None);
        };
        let Some(end) = number(&program["lookup_end"]) else {
            return Ok(None);
        };
        let Some(config_end) = number(&program["configuration_lookup_end"])
            .filter(|value| start <= *value && *value <= end)
        else {
            return Ok(None);
        };
        let Some(lookups) = trace.range(start, end) else {
            return Ok(None);
        };
        let mut valid = true;
        let mut configurations = BTreeSet::new();
        let mut reads = BTreeSet::new();
        for (offset, lookup) in lookups.enumerate() {
            cancellation.check()?;
            if lookup["outcome"] == "not_admitted" || !package.lookup(lookup) {
                valid = false;
            }
            if lookup["operation"] != "read_file" || lookup["outcome"] != "present" {
                continue;
            }
            let Some(path) = lookup["path"].as_str() else {
                return Ok(None);
            };
            if let Some((_, file)) = inputs.get(path) {
                if lookup["content_hash"] != files[file].content_hash.to_string() {
                    valid = false;
                }
                if start + offset < config_end {
                    configurations.insert(*file);
                } else {
                    reads.insert(*file);
                }
            } else if package.read(lookup) {
                if start + offset < config_end {
                    valid = false;
                }
            } else if start + offset < config_end
                || !libraries
                    .get(path)
                    .is_some_and(|hash| lookup["content_hash"] == *hash)
            {
                valid = false;
            }
        }
        if !program["effective_options"].is_object()
            || !program["configuration_diagnostics"]
                .as_array()
                .is_some_and(|rows| !rows.iter().any(|row| row["category"] == "error"))
            || !requested
                .iter()
                .any(|row| row["id"] == id && row["config_path"] == program["config_path"])
            || !program["config_path"]
                .as_str()
                .and_then(|path| inputs.get(&format!("{PROJECT}{path}")))
                .is_some_and(|(_, file)| configurations.contains(file))
        {
            valid = false;
        }
        let configurations = configurations
            .into_iter()
            .map(|id| {
                let file = files[&id];
                Ok(SourceRef::new(
                    file.repository,
                    file.generation,
                    SourceSpan::new(id, 0, file.byte_length)
                        .map_err(|_| ResolutionError::CountOverflow)?,
                    file.content_hash,
                    None,
                ))
            })
            .collect::<Result<Vec<_>, ResolutionError>>()?;
        output.push(ProgramFrame {
            packet: program,
            members,
            reads,
            valid,
            configurations,
        });
    }
    let expected = requested
        .iter()
        .map(|row| row["id"].as_str())
        .collect::<Option<BTreeSet<_>>>();
    if requested.len() != ids.len() || expected.as_ref() != Some(&ids) {
        return Ok(None);
    }
    Ok(Some(output))
}

fn number(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

pub(super) fn exact(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|row| row.len() == keys.len() && keys.iter().all(|key| row.contains_key(*key)))
}

pub(super) fn range(value: &Value) -> Option<Range> {
    if !exact(value, &["start", "end"]) {
        return None;
    }
    let (start, end) = (number(&value["start"])?, number(&value["end"])?);
    (start < end).then_some(Range { start, end })
}

pub(super) fn declaration(value: &Value) -> Option<Declaration> {
    if !exact(value, &["declaration", "name"]) {
        return None;
    }
    let row = Declaration {
        declaration: range(&value["declaration"])?,
        name: range(&value["name"])?,
    };
    row.declaration.contains(row.name).then_some(row)
}

fn binding(value: &Value) -> Option<Binding<'_>> {
    if !exact(
        value,
        &[
            "source",
            "qualified",
            "qualifier",
            "member",
            "name",
            "target",
            "namespace",
            "export_assignment",
            "global_alias",
        ],
    ) || !exact(&value["target"], &["path", "declaration", "name"])
    {
        return None;
    }
    let target = Declaration {
        declaration: range(&value["target"]["declaration"])?,
        name: range(&value["target"]["name"])?,
    };
    let row = Binding {
        source: value["source"].as_str()?,
        qualified: range(&value["qualified"])?,
        qualifier: range(&value["qualifier"])?,
        member: range(&value["member"])?,
        name: value["name"].as_str()?,
        target_path: value["target"]["path"].as_str()?,
        target,
        namespace: declaration(&value["namespace"])?,
        export_assignment: declaration(&value["export_assignment"])?,
        global_alias: declaration(&value["global_alias"])?,
    };
    (row.qualified.start == row.qualifier.start
        && row.qualified.end == row.member.end
        && row.qualifier.end < row.member.start
        && row.qualified.contains(row.member)
        && row.target.declaration.contains(row.target.name)
        && row.namespace.declaration.contains(row.target.declaration))
    .then_some(row)
}

fn range_work(row: Binding<'_>) -> Option<usize> {
    [
        row.qualified,
        row.qualifier,
        row.member,
        row.target.declaration,
        row.target.name,
        row.namespace.declaration,
        row.namespace.name,
        row.export_assignment.declaration,
        row.export_assignment.name,
        row.global_alias.declaration,
        row.global_alias.name,
    ]
    .into_iter()
    .try_fold(0usize, |total, range| {
        total.checked_add(range.end.checked_sub(range.start)?.div_ceil(4096))
    })
}

pub(super) fn physical(
    range: Range,
    path: &str,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<SourceRef> {
    let (text, id) = inputs.get(path)?;
    let file = files.get(id)?;
    range.get(text)?;
    let offset = |at| match file.encoding.as_str() {
        "utf-8" => Some(at),
        "utf-16le" | "utf-16be" => text
            .get(..at)?
            .encode_utf16()
            .count()
            .checked_mul(2)?
            .checked_add(2),
        _ => None,
    };
    let start = u64::try_from(offset(range.start)?).ok()?;
    let end = u64::try_from(offset(range.end)?).ok()?;
    let span = SourceSpan::new(*id, start, end).ok()?;
    (end <= file.byte_length).then(|| {
        SourceRef::new(
            file.repository,
            file.generation,
            span,
            file.content_hash,
            None,
        )
    })
}

pub(super) fn current(source: &SourceRef, files: &BTreeMap<FileId, &FileRecord>) -> bool {
    files.get(&source.span().file()).is_some_and(|file| {
        source.repository() == file.repository
            && source.generation() == file.generation
            && source.content_hash() == file.content_hash
            && source.span().start_byte() < source.span().end_byte()
            && source.span().end_byte() <= file.byte_length
    })
}

pub(super) fn native(
    provenance: FactId,
    document: &NormalizedIrDocument,
    frame: &super::SelectionFrame<'_>,
) -> bool {
    frame.provenance.get(&provenance).is_some_and(|producer| {
        matches!(
            producer.producer_kind,
            ProducerKind::Parser | ProducerKind::Derivation
        ) && producer.language == "typescript"
            && producer.repository == document.repository
            && producer.generation == document.generation
    })
}

pub(super) fn own_definition(
    entity: &EntityRecord,
    definition: &OccurrenceRecord,
    files: &BTreeMap<FileId, &FileRecord>,
) -> bool {
    let Some(source) = entity.evidence.source.as_ref() else {
        return false;
    };
    let owner = match entity.container {
        Some(ContainerRef::Entity(id)) => Some(id),
        _ => None,
    };
    current(source, files)
        && current(&definition.source, files)
        && definition.provenance == entity.provenance
        && definition.source.span().file() == source.span().file()
        && definition.source.span().start_byte() >= source.span().start_byte()
        && definition.source.span().end_byte() <= source.span().end_byte()
        && definition.syntactic_text_hash
            == rootlight_ids::content_hash(entity.canonical_name.as_bytes())
        && ((definition.evidence.source.as_ref(), definition.enclosing) == (Some(source), owner)
            || (definition.evidence.source.as_ref(), definition.enclosing)
                == (Some(&definition.source), Some(entity.id)))
}

pub(super) fn declaration_geometry(
    entity: &EntityRecord,
    declared: Declaration,
    path: &str,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
    prefixes: &[&str],
) -> bool {
    let Some(source) = entity.evidence.source.as_ref() else {
        return false;
    };
    let Some(full) = physical(declared.declaration, path, inputs, files) else {
        return false;
    };
    if source.span().file() != full.span().file()
        || source.span().end_byte() != full.span().end_byte()
        || source.span().start_byte() < full.span().start_byte()
    {
        return false;
    }
    let Some((text, _)) = inputs.get(path) else {
        return false;
    };
    let text = declared.declaration.get(text).unwrap_or_default();
    // Native declarations omit the export/declare wrapper retained by TypeScript.
    prefixes.iter().any(|prefix| {
        let mut rest = text;
        for token in prefix.split_whitespace() {
            let Some(next) = trivia(rest).and_then(|rest| word(rest, token)) else {
                return false;
            };
            rest = next;
        }
        let Some(trimmed) = trivia(rest) else {
            return false;
        };
        let skipped = text.len() - trimmed.len();
        let start = declared.declaration.start + skipped;
        physical(
            Range {
                start,
                end: declared.declaration.end,
            },
            path,
            inputs,
            files,
        )
        .is_some_and(|candidate| candidate == *source)
    })
}

fn syntax_sources(
    row: Binding<'_>,
    namespace: &str,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<Vec<SourceRef>> {
    let (source, _) = inputs.get(row.source)?;
    let (target, _) = inputs.get(row.target_path)?;
    if !syntax_text(row, namespace, source, target) {
        return None;
    }
    let mut sources = Vec::new();
    for range in [row.qualified, row.qualifier, row.member] {
        sources.push(physical(range, row.source, inputs, files)?);
    }
    for range in [
        row.target.declaration,
        row.target.name,
        row.namespace.declaration,
        row.namespace.name,
        row.export_assignment.declaration,
        row.export_assignment.name,
        row.global_alias.declaration,
        row.global_alias.name,
    ] {
        sources.push(physical(range, row.target_path, inputs, files)?);
    }
    Some(sources)
}

fn syntax_text(row: Binding<'_>, namespace: &str, source: &str, target: &str) -> bool {
    let Some(alias) = row.qualifier.get(source) else {
        return false;
    };
    row.member.get(source) == Some(row.name)
        && row.target.name.get(target) == Some(row.name)
        && row.namespace.name.get(target) == Some(namespace)
        && row.export_assignment.name.get(target) == Some(namespace)
        && row.global_alias.name.get(target) == Some(alias)
        && source
            .get(row.qualifier.end..row.member.start)
            .is_some_and(dot_separator)
        && row
            .export_assignment
            .declaration
            .get(target)
            .is_some_and(|text| export_statement(text, namespace, false))
        && row
            .global_alias
            .declaration
            .get(target)
            .is_some_and(|text| export_statement(text, alias, true))
}

pub(super) fn trivia(mut text: &str) -> Option<&str> {
    loop {
        text = text.trim_start_matches(space);
        if let Some(rest) = text.strip_prefix("//") {
            text = rest.get(rest.find(['\r', '\n', '\u{2028}', '\u{2029}'])?..)?;
        } else if let Some(rest) = text.strip_prefix("/*") {
            text = rest.get(rest.find("*/")?.checked_add(2)?..)?;
        } else {
            return Some(text);
        }
    }
}

fn space(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

fn dot_separator(text: &str) -> bool {
    trivia(text)
        .and_then(|text| text.strip_prefix('.'))
        .and_then(trivia)
        .is_some_and(str::is_empty)
}

pub(super) fn export_statement(text: &str, namespace: &str, global: bool) -> bool {
    let Some(mut rest) = trivia(text).and_then(|text| word(text, "export")) else {
        return false;
    };
    if global {
        for token in ["as", "namespace"] {
            let Some(next) = trivia(rest).and_then(|rest| word(rest, token)) else {
                return false;
            };
            rest = next;
        }
    } else {
        let Some(next) = trivia(rest).and_then(|rest| rest.strip_prefix('=')) else {
            return false;
        };
        rest = next;
    }
    let Some(rest) = trivia(rest)
        .and_then(|rest| word(rest, namespace))
        .and_then(trivia)
    else {
        return false;
    };
    let rest = rest.strip_prefix(';').unwrap_or(rest);
    trivia(rest).is_some_and(str::is_empty)
}

fn word<'a>(text: &'a str, token: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(token)?;
    (rest.is_empty()
        || rest.starts_with(['=', ';'])
        || rest.starts_with("/*")
        || rest.starts_with("//")
        || rest.starts_with(space))
    .then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row() -> Value {
        json!({"source":"/__rootlight_project__/consumer.ts","qualified":{"start":10,"end":21},
            "qualifier":{"start":10,"end":15},"member":{"start":16,"end":21},"name":"Entry",
            "target":{"path":"/__rootlight_project__/provider.d.ts","declaration":{"start":25,"end":70},"name":{"start":37,"end":42}},
            "namespace":{"declaration":{"start":0,"end":90},"name":{"start":18,"end":23}},
            "export_assignment":{"declaration":{"start":100,"end":115},"name":{"start":109,"end":114}},
            "global_alias":{"declaration":{"start":116,"end":142},"name":{"start":136,"end":141}}})
    }

    #[test]
    fn umd_rows_keep_exact_closed_geometry() {
        let valid = row();
        let parsed = binding(&valid).unwrap();
        assert_eq!(parsed.member, Range { start: 16, end: 21 });
        for key in [
            "source",
            "qualified",
            "qualifier",
            "member",
            "name",
            "target",
            "namespace",
            "export_assignment",
            "global_alias",
        ] {
            let mut changed = valid.clone();
            changed.as_object_mut().unwrap().remove(key);
            assert!(binding(&changed).is_none(), "{key}");
        }
        let mut changed = valid.clone();
        changed["unexpected"] = json!(true);
        assert!(binding(&changed).is_none());
        let mut changed = valid.clone();
        changed["qualified"]["end"] = json!(22);
        assert!(binding(&changed).is_none());
        let mut changed = valid.clone();
        changed["namespace"]["declaration"]["end"] = json!(60);
        assert!(binding(&changed).is_none());
        let mut changed = valid;
        changed["member"]["start"] = json!(14);
        assert!(binding(&changed).is_none());
    }

    #[test]
    fn umd_export_witnesses_allow_one_separator_and_exact_names() {
        for text in [
            "export = Ridge",
            "export=Ridge;",
            "export  =\r\n Ridge ;",
            "export /* operand */ = Ridge;",
        ] {
            assert!(export_statement(text, "Ridge", false), "{text}");
        }
        for text in ["export as namespace Ridge", "export\tas namespace Ridge;"] {
            assert!(export_statement(text, "Ridge", true), "{text}");
        }
        for text in [
            "export = Decoy",
            "export == Ridge",
            "export = Ridge;;",
            "exported = Ridge",
            "export = Ridge.extra",
        ] {
            assert!(!export_statement(text, "Ridge", false), "{text}");
        }
        assert!(!export_statement(
            "export as namespace Decoy",
            "Ridge",
            true
        ));
        assert!(!export_statement("export asnamespace Ridge", "Ridge", true));
    }

    #[test]
    fn qualified_name_separator_keeps_bounded_trivia() {
        for text in [".", " /* namespace */ . /* member */ ", "// first\r\n.\t"] {
            assert!(dot_separator(text), "{text}");
        }
        for text in ["?.", "..", "/* unfinished .", ". extra", "+ ."] {
            assert!(!dot_separator(text), "{text}");
        }
        assert!(export_statement("export = Internal;", "Internal", false));
        assert!(export_statement(
            "export as namespace External;",
            "External",
            true
        ));
        assert!(!export_statement(
            "export as namespace External;",
            "Internal",
            true
        ));
    }

    #[test]
    fn global_alias_is_independent_of_local_namespace_identity() {
        let source = "// λ😀\ntype Alias = External /* scope */ . Label;";
        let target = "// λ😀\ndeclare namespace Internal { export type Label = string; }\nexport = Internal;\nexport as namespace External;";
        let locate = |text: &str, value: &str| {
            let start = text.find(value).unwrap();
            Range {
                start,
                end: start + value.len(),
            }
        };
        let qualifier = locate(source, "External");
        let member = locate(source, "Label");
        let export = locate(target, "export = Internal;");
        let alias = locate(target, "export as namespace External;");
        let row = Binding {
            source: "/__rootlight_project__/consumer.ts",
            target_path: "/__rootlight_project__/provider.d.ts",
            qualified: Range {
                start: qualifier.start,
                end: member.end,
            },
            qualifier,
            member,
            name: "Label",
            target: Declaration {
                declaration: locate(target, "export type Label = string;"),
                name: locate(target, "Label"),
            },
            namespace: Declaration {
                declaration: locate(
                    target,
                    "declare namespace Internal { export type Label = string; }",
                ),
                name: locate(target, "Internal"),
            },
            export_assignment: Declaration {
                declaration: export,
                name: Range {
                    start: export.start + 9,
                    end: export.end - 1,
                },
            },
            global_alias: Declaration {
                declaration: alias,
                name: Range {
                    start: alias.start + 20,
                    end: alias.end - 1,
                },
            },
        };
        assert!(syntax_text(row, "Internal", source, target));
        assert!(!syntax_text(row, "External", source, target));
        let mut changed = row;
        changed.global_alias.name = row.namespace.name;
        assert!(!syntax_text(changed, "Internal", source, target));
    }

    #[test]
    fn duplicate_observations_never_choose_the_first_row() {
        let mut selected = BTreeMap::new();
        unique(&mut selected, 7, 11);
        unique(&mut selected, 7, 11);
        assert_eq!(selected[&7], None);
        unique(&mut selected, 7, 23);
        assert_eq!(selected[&7], None);
    }

    #[test]
    fn work_accounts_for_long_witness_text_and_checked_ranges() {
        let value = row();
        let short = binding(&value).unwrap();
        let mut long = short;
        long.namespace.declaration.end += 128 * 1024;
        assert!(range_work(long).unwrap() > range_work(short).unwrap());
        let mut malformed = short;
        malformed.qualified.start = usize::MAX;
        assert!(range_work(malformed).is_none());
    }
}
