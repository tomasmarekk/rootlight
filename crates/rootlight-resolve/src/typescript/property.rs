//! Property declaration authority requires every applicable actual Program.
//! Full lookup intervals and source members are checked once per selection;
//! this stage never turns a property type or signature into a runtime callee.

use super::*;
use rootlight_ir::{
    FactRef, NormalizedIrDocument, OccurrenceTarget, SourceRef, TypeScriptCompilerProperty,
    TypeScriptCompilerPropertyKind, decode_typescript_compiler_property_envelope,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const RULE: &str = "typescript-compiler-property-v1.host-selected-programs";
pub(crate) const REFERENCE: &str = "typescript.member_name.reference";
const PROJECT: &str = "/__rootlight_project__/";
const PARAMETER_PROPERTY_DEFINITION: &str = "typescript.parameter_property_field.definition";
const CLASS_FIELD_DEFINITION: &str = "typescript.property_identifier.definition";

pub(super) mod package_context;

pub(crate) struct Proof {
    pub(crate) certificate: TypeScriptCompilerProperty,
    pub(crate) envelope: ExtensionEnvelope,
    pub(crate) reference: OccurrenceRecord,
    pub(crate) target: EntityRecord,
    pub(crate) target_definition: OccurrenceRecord,
    pub(crate) compiler: ProvenanceRecord,
}

pub(crate) fn required_work(
    document: &NormalizedIrDocument,
    preparation: &ExtensionPreparation,
) -> Result<usize, ResolutionError> {
    preparation.check_frame(&document.extensions)?;
    if preparation.properties.is_empty() {
        return Ok(0);
    }
    [
        document.files.len(),
        document.entities.len(),
        document.provenance.len(),
    ]
    .into_iter()
    .try_fold(preparation.property_work()?, |total, size| {
        total
            .checked_add(size)
            .ok_or(ResolutionError::CountOverflow)
    })
}

pub(crate) fn select(
    document: &NormalizedIrDocument,
    preparation: &Preparation,
    work: &mut ResolutionWorkBudget,
    bounded: bool,
    cancellation: &Cancellation,
) -> Result<(Vec<Proof>, usize), ResolutionError> {
    let frame = super::SelectionFrame::build(document, cancellation)?;
    let Some(capture) = preparation.extensions.capture(
        &frame.files,
        &frame.provenance,
        &document.extensions,
        cancellation,
    )?
    else {
        return Ok((Vec::new(), 0));
    };
    select_with_frame(
        document,
        preparation,
        &frame,
        capture,
        work,
        bounded,
        cancellation,
    )
}

struct Program<'a> {
    id: &'a str,
    members: BTreeSet<FileId>,
    body_reads: BTreeSet<FileId>,
    profile: Option<rootlight_ir::TypeScriptCompilerPropertyProfile>,
    observations: BTreeMap<SourceSpan, Option<&'a Value>>,
}

pub(super) fn select_with_frame(
    document: &NormalizedIrDocument,
    preparation: &Preparation,
    frame: &super::SelectionFrame<'_>,
    capture: &super::compiler::Capture,
    work: &mut ResolutionWorkBudget,
    bounded: bool,
    cancellation: &Cancellation,
) -> Result<(Vec<Proof>, usize), ResolutionError> {
    if preparation.extensions.properties.is_empty() {
        return Ok((Vec::new(), 0));
    }
    frame.check(document)?;
    let occurrences = preparation
        .occurrences
        .as_ref()
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    occurrences.check_frame(&document.occurrences)?;
    let extensions = &preparation.extensions;
    extensions.check_frame(&document.extensions)?;
    let Some(json) = capture.json(cancellation)? else {
        return Ok((Vec::new(), 0));
    };
    let (request, response) = (&json.request, &json.response);
    if request["schema"] != "rootlight.typescript_program_request/1"
        || response["schema"] != "rootlight.typescript_program_result/1"
        || request["request_id"] != response["request_id"]
        || response["scope"] != "compiler_program_only"
        || request["compiler"]["version"] != "4.9.5"
        || response["compiler_version"] != "4.9.5"
        || request["compiler"]["bundle_digest"] != response["bundle_digest"]
        || request["compiler"]["bundle_digest"]
            != capture
                .provenance
                .binary_digest
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
    {
        return Ok((Vec::new(), 0));
    }
    let Some(inputs) = request_sources(request, &frame.files) else {
        return Ok((Vec::new(), 0));
    };
    let Some(lookup_work) = program_work(json) else {
        return Ok((Vec::new(), 0));
    };
    if let Err(error) = work.consume_many(lookup_work) {
        return if bounded {
            Ok((Vec::new(), lookup_work))
        } else {
            Err(error)
        };
    }
    let Some(programs) = programs(json, &inputs, &frame.files, cancellation)? else {
        return Ok((Vec::new(), 0));
    };
    let inventory =
        match rootlight_ir::typescript_compiler_module_inventory(&document.files, || {
            cancellation.check().is_ok()
        }) {
            Ok(value) => value,
            Err(_) => {
                cancellation.check()?;
                return Ok((Vec::new(), 0));
            }
        };
    let envelopes = extensions.records(
        &extensions.properties,
        &document.extensions,
        rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE,
    )?;
    let mut sites = BTreeMap::new();
    for envelope in &envelopes {
        cancellation.check()?;
        if let Ok(proof) = decode_typescript_compiler_property_envelope(envelope) {
            sites
                .entry(proof.member)
                .and_modify(|unique| *unique = false)
                .or_insert(true);
        }
    }
    let mut output = Vec::new();
    for envelope in envelopes {
        cancellation.check()?;
        let Ok(proof) = decode_typescript_compiler_property_envelope(envelope) else {
            continue;
        };
        let selected = (|| {
            let full = envelope.evidence.source.as_ref()?;
            let reference = occurrences.member_reference(proof.member, &document.occurrences)?;
            let target = *frame.entities.get(&proof.target)?;
            let definition = occurrences.definition(target.id, &document.occurrences)?;
            let native = *frame.provenance.get(&proof.native_provenance)?;
            let owner = match target.container {
                Some(ContainerRef::Entity(owner)) => Some(owner),
                _ => None,
            };
            let evidence_and_owner = (definition.evidence.source.as_ref(), definition.enclosing);
            let class_source = || {
                owner
                    .and_then(|id| frame.entities.get(&id))
                    .filter(|owner| {
                        owner.kind == EntityKind::Class
                            && owner.language == "typescript"
                            && !owner.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                            && frame.provenance.get(&owner.provenance).is_some_and(|p| {
                                native_producer(p, document.repository, document.generation)
                            })
                    })
                    .and_then(|owner| owner.evidence.source.as_ref())
                    .filter(|source| {
                        source.span().file() == proof.declaration.span().file()
                            && current(source, &frame.files)
                    })
            };
            let valid_declaration_kind = match proof.kind {
                TypeScriptCompilerPropertyKind::PropertySignature => {
                    definition.syntax_kind != PARAMETER_PROPERTY_DEFINITION
                        && !(definition.syntax_kind == CLASS_FIELD_DEFINITION
                            && class_source().is_some())
                }
                TypeScriptCompilerPropertyKind::ParameterProperty => {
                    definition.syntax_kind == PARAMETER_PROPERTY_DEFINITION
                        && class_source().is_some()
                }
                TypeScriptCompilerPropertyKind::PropertyDeclaration => {
                    definition.syntax_kind == CLASS_FIELD_DEFINITION
                        && class_source().is_some_and(|source| {
                            let span = source.span();
                            let declaration = proof.declaration.span();
                            let access = full.span();
                            span.file() == access.file()
                                && span.start_byte()
                                    <= declaration.start_byte().min(access.start_byte())
                                && span.end_byte() >= declaration.end_byte().max(access.end_byte())
                        })
                }
            };
            let mut expected = capture.parents.clone();
            expected.extend([
                FactRef::File(full.span().file()),
                FactRef::File(proof.declaration.span().file()),
                FactRef::Entity(proof.target),
                FactRef::Fact(proof.native_provenance),
            ]);
            if sites.get(&proof.member) != Some(&true)
                || proof.inventory != inventory
                || envelope.repository != document.repository
                || envelope.generation != document.generation
                || envelope.provenance != capture.provenance.id
                || proof.context != capture.provenance.build_context.digest()
                || proof.context != capture.provenance.producer.configuration_hash()
                || proof.bundle != capture.provenance.binary_digest
                || envelope
                    .evidence
                    .derivation
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>()
                    != expected
                || frame
                    .files
                    .get(&full.span().file())
                    .is_none_or(|file| file.language != "typescript")
                || frame
                    .files
                    .get(&proof.declaration.span().file())
                    .is_none_or(|file| file.language != "typescript")
                || !current(full, &frame.files)
                || !current(&reference.source, &frame.files)
                || !current(&proof.declaration, &frame.files)
                || !current(&proof.declaration_name, &frame.files)
                || reference.provenance != proof.native_provenance
                || !native_producer(native, document.repository, document.generation)
                || reference.repository != document.repository
                || reference.generation != document.generation
                || reference.file != reference.source.span().file()
                || reference.role != OccurrenceRole::Reference
                || reference.syntax_kind != REFERENCE
                || reference.evidence.source.as_ref() != Some(&reference.source)
                || !matches!(reference.target,OccurrenceTarget::Unresolved{text_hash} if text_hash==reference.syntactic_text_hash)
                || reference.syntactic_text_hash
                    != rootlight_ids::content_hash(proof.name.as_bytes())
                || target.kind != EntityKind::Field
                || !valid_declaration_kind
                || target.language != "typescript"
                || target.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                || target.canonical_name != proof.name
                || target.evidence.source.as_ref() != Some(&proof.declaration)
                || !frame
                    .provenance
                    .get(&target.provenance)
                    .is_some_and(|p| native_producer(p, document.repository, document.generation))
                || definition.provenance != target.provenance
                || definition.source != proof.declaration_name
                || (evidence_and_owner != (Some(&proof.declaration), owner)
                    && evidence_and_owner != (Some(&proof.declaration_name), Some(target.id)))
                || definition.syntactic_text_hash != reference.syntactic_text_hash
                || !current(&definition.source, &frame.files)
            {
                return None;
            }
            if !agreement(&proof, full, &programs, &inputs, &frame.files) {
                return None;
            }
            Some(Proof {
                certificate: proof,
                envelope: envelope.clone(),
                reference: reference.clone(),
                target: target.clone(),
                target_definition: definition.clone(),
                compiler: capture.provenance.clone(),
            })
        })();
        if let Some(proof) = selected {
            output
                .try_reserve(1)
                .map_err(|_| ResolutionError::CountOverflow)?;
            output.push(proof);
        }
    }
    Ok((output, 0))
}

pub(super) fn program_work(json: &super::compiler::CaptureJson) -> Option<usize> {
    let request = &json.request;
    let programs = json.response["programs"]
        .as_array()
        .filter(|p| p.len() <= 16)?;
    let lookups = json.lookups()?;
    let mut work = request["libraries"]
        .as_array()?
        .len()
        .checked_add(package_context::work(request)?)?;
    for program in programs {
        let start = usize::try_from(program["lookup_start"].as_u64()?).ok()?;
        let end = usize::try_from(program["lookup_end"].as_u64()?).ok()?;
        let length = end.checked_sub(start).filter(|_| end <= lookups.len())?;
        let members = program["source_files"]
            .as_array()
            .filter(|m| m.len() <= 8192)?
            .len();
        let observations = program["property_bindings"].as_array().map_or(0, Vec::len);
        if observations > 4096 {
            return None;
        }
        work = work
            .checked_add(length)?
            .checked_add(members)?
            .checked_add(observations)?;
    }
    Some(work)
}

fn programs<'a>(
    json: &'a super::compiler::CaptureJson,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<Vec<Program<'a>>>, ResolutionError> {
    let (request, response) = (&json.request, &json.response);
    let Some(rows) = response["programs"].as_array().filter(|p| p.len() <= 16) else {
        return Ok(None);
    };
    let Some(lookups) = json.lookups() else {
        return Ok(None);
    };
    let mut libraries = BTreeMap::new();
    let Some(libs) = request["libraries"].as_array().filter(|r| r.len() <= 512) else {
        return Ok(None);
    };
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
    let mut ids = BTreeSet::new();
    let mut output = Vec::new();
    for program in rows {
        cancellation.check()?;
        let Some(id) = program["id"].as_str().filter(|id| ids.insert(*id)) else {
            return Ok(None);
        };
        let Some(member_rows) = program["source_files"].as_array() else {
            return Ok(None);
        };
        let mut members = BTreeSet::new();
        let mut external_members = BTreeSet::new();
        let mut valid = true;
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
                if !package.member(member) || !external_members.insert(path) {
                    return Ok(None);
                }
            } else {
                return Ok(None);
            }
        }
        let start = program["lookup_start"]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok());
        let end = program["lookup_end"]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok());
        let config_end = program["configuration_lookup_end"]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok());
        let Some((start, end, config_end)) =
            start.zip(end).zip(config_end).map(|((s, e), c)| (s, e, c))
        else {
            return Ok(None);
        };
        let Some(trace) = lookups.range(start, end) else {
            return Ok(None);
        };
        if config_end < start || config_end > end {
            return Ok(None);
        }
        let mut observations = BTreeMap::new();
        let mut requires_body_reads = false;
        if let Some(rows) = program["property_bindings"].as_array() {
            for row in rows {
                cancellation.check()?;
                requires_body_reads |= matches!(
                    row["kind"].as_str(),
                    Some("parameter_property" | "property_declaration")
                );
                let Some(path) = row["source"].as_str() else {
                    return Ok(None);
                };
                let Some(member) = physical(&row["member"], path, inputs, files) else {
                    return Ok(None);
                };
                if !members.contains(&member.file()) {
                    return Ok(None);
                }
                observations
                    .entry(member)
                    .and_modify(|row| *row = None)
                    .or_insert(Some(row));
            }
        } else {
            valid = false;
        }
        let mut body_reads = BTreeSet::new();
        let mut configuration = BTreeSet::new();
        for (offset, lookup) in trace.enumerate() {
            cancellation.check()?;
            if lookup["outcome"] == "not_admitted" {
                valid = false;
            }
            if !package.lookup(lookup) {
                valid = false;
            }
            if lookup["operation"] == "read_file" && lookup["outcome"] == "present" {
                let Some(path) = lookup["path"].as_str() else {
                    return Ok(None);
                };
                if let Some((_, file)) = inputs.get(path) {
                    if lookup["content_hash"] != files[file].content_hash.to_string() {
                        valid = false;
                    } else if start + offset < config_end {
                        configuration.insert(*file);
                    } else if requires_body_reads && members.contains(file) {
                        body_reads.insert(*file);
                    }
                } else if package.read(lookup) {
                    // External context remains in the complete capture parents;
                    // configuration SourceRefs still require physical project inputs.
                    if start + offset < config_end {
                        valid = false;
                    }
                } else if !libraries
                    .get(path)
                    .is_some_and(|hash| lookup["content_hash"] == *hash)
                {
                    valid = false;
                }
            }
        }
        if program["effective_options"]["noEmit"] != true
            || !program["effective_options"].is_object()
            || !program["configuration_diagnostics"]
                .as_array()
                .is_some_and(|rows| !rows.iter().any(|d| d["category"] == "error"))
            || !request["profiles"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|p| p["id"] == id && p["config_path"] == program["config_path"])
            })
        {
            valid = false;
        }
        let config_path = program["config_path"]
            .as_str()
            .map(|p| format!("{PROJECT}{p}"));
        if !config_path
            .as_ref()
            .and_then(|p| inputs.get(p))
            .is_some_and(|(_, file)| configuration.contains(file))
        {
            valid = false;
        }
        let mut configuration_sources = Vec::new();
        for id in configuration {
            let file = files[&id];
            configuration_sources.push(SourceRef::new(
                file.repository,
                file.generation,
                SourceSpan::new(id, 0, file.byte_length)
                    .map_err(|_| ResolutionError::CountOverflow)?,
                file.content_hash,
                None,
            ));
        }
        configuration_sources.sort_unstable();
        let effective_options = rootlight_ids::content_hash(
            &serde_json::to_vec(&program["effective_options"])
                .map_err(|_| ResolutionError::CountOverflow)?,
        );
        output.push(Program {
            id,
            members,
            body_reads,
            profile: valid.then_some(rootlight_ir::TypeScriptCompilerPropertyProfile {
                id: id.to_owned(),
                configuration_sources,
                effective_options,
            }),
            observations,
        });
    }
    let expected = request["profiles"].as_array().and_then(|rows| {
        rows.iter()
            .map(|p| p["id"].as_str())
            .collect::<Option<BTreeSet<_>>>()
    });
    if request["profiles"]
        .as_array()
        .is_none_or(|profiles| profiles.len() != ids.len())
        || expected.as_ref() != Some(&ids)
    {
        return Ok(None);
    }
    Ok(Some(output))
}

fn agreement(
    proof: &TypeScriptCompilerProperty,
    full: &SourceRef,
    programs: &[Program<'_>],
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> bool {
    let source = full.span().file();
    let target = proof.declaration.span().file();
    let source_path = format!("{PROJECT}{}", files[&source].path);
    let target_path = format!("{PROJECT}{}", files[&target].path);
    let kind = match proof.kind {
        TypeScriptCompilerPropertyKind::PropertySignature => "property_signature",
        TypeScriptCompilerPropertyKind::ParameterProperty => "parameter_property",
        TypeScriptCompilerPropertyKind::PropertyDeclaration => "property_declaration",
    };
    let mut applicable = BTreeSet::new();
    for program in programs
        .iter()
        .filter(|p| p.members.contains(&full.span().file()))
    {
        applicable.insert(program.id);
        let Some(profile) = &program.profile else {
            return false;
        };
        if !program.members.contains(&target)
            || (proof.kind != TypeScriptCompilerPropertyKind::PropertySignature
                && !(program.body_reads.contains(&source) && program.body_reads.contains(&target)))
            || proof.profiles.iter().filter(|p| p.id == program.id).count() != 1
            || !proof.profiles.contains(profile)
        {
            return false;
        }
        let Some(row) = program.observations.get(&proof.member).copied().flatten() else {
            return false;
        };
        if row["source"] != source_path
            || row["kind"] != kind
            || row["name"] != proof.name
            || row["target"]["path"] != target_path
            || physical(&row["access"], &source_path, inputs, files) != Some(full.span())
            || physical(&row["receiver"], &source_path, inputs, files) != Some(proof.receiver)
            || physical(&row["member"], &source_path, inputs, files) != Some(proof.member)
            || physical(&row["target"]["declaration"], &target_path, inputs, files)
                != Some(proof.declaration.span())
            || physical(&row["target"]["name"], &target_path, inputs, files)
                != Some(proof.declaration_name.span())
        {
            return false;
        }
        let Some((text, _)) = inputs.get(&source_path) else {
            return false;
        };
        let Some((target_text, _)) = inputs.get(&target_path) else {
            return false;
        };
        let Some(range) = decoded_range(&row["member"]) else {
            return false;
        };
        let Some(receiver) = decoded_range(&row["receiver"]) else {
            return false;
        };
        let Some(name) = decoded_range(&row["target"]["name"]) else {
            return false;
        };
        if text.get(range.clone()) != Some(proof.name.as_str())
            || target_text.get(name) != Some(proof.name.as_str())
            || (proof.kind == TypeScriptCompilerPropertyKind::PropertyDeclaration
                && text.get(receiver.clone()) != Some("this"))
            || !text
                .get(receiver.end..range.start)
                .is_some_and(|separator| separator.trim() == ".")
        {
            return false;
        }
    }
    !applicable.is_empty() && applicable == proof.profiles.iter().map(|p| p.id.as_str()).collect()
}

fn request_sources<'a>(
    request: &'a Value,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<BTreeMap<String, (&'a str, FileId)>> {
    let sources = request["sources"].as_array()?;
    if sources.len() != files.len() {
        return None;
    }
    let paths = files
        .values()
        .map(|file| (file.path.as_str(), *file))
        .collect::<BTreeMap<_, _>>();
    let mut inputs = BTreeMap::new();
    for source in sources {
        let path = source["path"].as_str()?;
        let file = paths.get(path)?;
        if source["file_id"] != file.id.to_string()
            || source["content_hash"] != file.content_hash.to_string()
            || inputs
                .insert(
                    format!("{PROJECT}{path}"),
                    (source["text"].as_str()?, file.id),
                )
                .is_some()
        {
            return None;
        }
    }
    Some(inputs)
}
fn decoded_range(value: &Value) -> Option<std::ops::Range<usize>> {
    let start = usize::try_from(value["start"].as_u64()?).ok()?;
    let end = usize::try_from(value["end"].as_u64()?).ok()?;
    (start < end).then_some(start..end)
}
fn physical(
    range: &Value,
    path: &str,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<SourceSpan> {
    let (text, id) = inputs.get(path)?;
    let file = files.get(id)?;
    let range = decoded_range(range)?;
    text.get(range.clone())?;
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
    (end <= file.byte_length)
        .then(|| SourceSpan::new(*id, start, end).ok())
        .flatten()
}
fn current(source: &SourceRef, files: &BTreeMap<FileId, &FileRecord>) -> bool {
    files.get(&source.span().file()).is_some_and(|file| {
        source.repository() == file.repository
            && source.generation() == file.generation
            && source.content_hash() == file.content_hash
            && source.span().start_byte() < source.span().end_byte()
            && source.span().end_byte() <= file.byte_length
    })
}
fn native_producer(
    producer: &ProvenanceRecord,
    repository: rootlight_ids::RepositoryId,
    generation: rootlight_ids::GenerationId,
) -> bool {
    matches!(
        producer.producer_kind,
        ProducerKind::Parser | ProducerKind::Derivation
    ) && producer.language == "typescript"
        && producer.repository == repository
        && producer.generation == generation
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn full_program_lookup_work_is_reserved_once_and_atomically() {
        let request = json!({"libraries":[]});
        let response = json!({"programs":[{"lookup_start":0,"lookup_end":2,"source_files":[{},{}],"property_bindings":[{}]}],"lookups":[{},{}]});
        let program_work = |response: &Value| {
            let view = crate::typescript::compiler::CaptureJson::parse(
                &serde_json::to_vec(&request).unwrap(),
                &serde_json::to_vec(response).unwrap(),
                &Cancellation::new(),
            )
            .unwrap()?;
            super::program_work(&view)
        };
        assert_eq!(program_work(&response), Some(5));
        let mut short = ResolutionWorkBudget::new(4);
        assert!(
            short
                .consume_many(program_work(&response).unwrap())
                .is_err()
        );
        assert_eq!(short.remaining(), 4);
        let mut exact = ResolutionWorkBudget::new(5);
        exact
            .consume_many(program_work(&response).unwrap())
            .unwrap();
        assert_eq!(exact.remaining(), 0);
        let mut malformed = response;
        malformed["programs"][0]["lookup_end"] = json!(3);
        assert_eq!(program_work(&malformed), None);
    }
}
