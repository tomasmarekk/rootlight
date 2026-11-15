//! Selected-program JSX names require exact native and retained checker witnesses.
//! This index supplies source-owned materialization only; generic name scoring
//! and runtime JSX lowering never participate in its authority.

use super::*;
use rootlight_ir::{
    FactRef, NormalizedIrDocument, OccurrenceTarget, SourceRef, TypeScriptCompilerJsx,
    TypeScriptCompilerJsxKind, TypeScriptProgramCaptureKind,
    decode_typescript_compiler_jsx_envelope,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const RULE: &str = "typescript-compiler-jsx-v1.host-selected-programs";
pub(crate) const REFERENCE: &str = "typescript.jsx_compiler_tag.reference";
pub(crate) const GAP: &str = "jsx-runtime-and-component-binding-unavailable";

pub(crate) struct Proof {
    pub(crate) certificate: TypeScriptCompilerJsx,
    pub(crate) envelope: ExtensionEnvelope,
    pub(crate) element: EntityRecord,
    pub(crate) definition: OccurrenceRecord,
    pub(crate) target: EntityRecord,
    pub(crate) target_definition: OccurrenceRecord,
    pub(crate) compiler: ProvenanceRecord,
}

pub(crate) fn required_work(document: &NormalizedIrDocument) -> Result<usize, ResolutionError> {
    if !document
        .extensions
        .iter()
        .any(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE)
    {
        return Ok(0);
    }
    let mut count = 0_usize;
    for size in [
        document.files.len(),
        document.entities.len(),
        document
            .provenance
            .iter()
            .filter(|p| p.producer_kind != ProducerKind::Rule)
            .count(),
        document.occurrences.len(),
        document.extensions.len(),
    ] {
        count = count
            .checked_add(size)
            .ok_or(ResolutionError::CountOverflow)?;
    }
    for extension in &document.extensions {
        count = count
            .checked_add(extension.payload.len().div_ceil(4096))
            .ok_or(ResolutionError::CountOverflow)?;
    }
    Ok(count)
}

pub(crate) fn select(
    document: &NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<Vec<Proof>, ResolutionError> {
    let files = document
        .files
        .iter()
        .map(|f| (f.id, f))
        .collect::<BTreeMap<_, _>>();
    let entities = document
        .entities
        .iter()
        .map(|e| (e.id, e))
        .collect::<BTreeMap<_, _>>();
    let provenance = document
        .provenance
        .iter()
        .map(|p| (p.id, p))
        .collect::<BTreeMap<_, _>>();
    let Some(capture) =
        super::compiler::capture(&files, &provenance, &document.extensions, cancellation)?
    else {
        return Ok(Vec::new());
    };
    let inventory =
        match rootlight_ir::typescript_compiler_module_inventory(&document.files, || {
            cancellation.check().is_ok()
        }) {
            Ok(inventory) => inventory,
            Err(_) => {
                cancellation.check()?;
                return Ok(Vec::new());
            }
        };
    let packet = |kind| {
        rootlight_ir::decode_typescript_program_capture_packet(
            &document.extensions,
            kind,
            capture.provenance.build_context.digest(),
        )
        .ok()
        .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
    };
    let (Some(request), Some(response)) = (
        packet(TypeScriptProgramCaptureKind::Request),
        packet(TypeScriptProgramCaptureKind::Response),
    ) else {
        return Ok(Vec::new());
    };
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
        return Ok(Vec::new());
    }
    let Some(inputs) = request_sources(&request, &files) else {
        return Ok(Vec::new());
    };
    let mut definitions = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if occurrence.role == OccurrenceRole::Definition
            && let OccurrenceTarget::Resolved { symbol } = occurrence.target
        {
            definitions
                .entry(symbol)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(occurrence));
        }
    }
    let mut sites = BTreeMap::new();
    for envelope in document
        .extensions
        .iter()
        .filter(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE)
    {
        if let Some(source) = &envelope.evidence.source {
            sites
                .entry(source.span())
                .and_modify(|entry| *entry = false)
                .or_insert(true);
        }
    }
    let mut output = Vec::new();
    for envelope in document
        .extensions
        .iter()
        .filter(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE)
    {
        cancellation.check()?;
        let Ok(proof) = decode_typescript_compiler_jsx_envelope(envelope) else {
            continue;
        };
        let selected = (|| {
            let source = envelope.evidence.source.as_ref()?;
            let element = *entities.get(&proof.element)?;
            let target = *entities.get(&proof.target)?;
            let definition = definitions.get(&element.id)?.as_ref().copied()?;
            let target_definition = definitions.get(&target.id)?.as_ref().copied()?;
            let mut expected = capture.parents.clone();
            expected.extend([
                FactRef::File(source.span().file()),
                FactRef::File(proof.declaration.span().file()),
                FactRef::Entity(proof.element),
                FactRef::Entity(proof.target),
            ]);
            if sites.get(&source.span()) != Some(&true)
                || proof.inventory != inventory
                || envelope.provenance != capture.provenance.id
                || envelope.repository != capture.provenance.repository
                || envelope.generation != capture.provenance.generation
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
                || !current(source, &files)
                || !current(&proof.declaration, &files)
                || !current(&proof.declaration_name, &files)
                || !native_entity(element, &files, &provenance)
                || element.kind != EntityKind::MarkupElement
                || element.canonical_name != proof.name
                || element.evidence.source.as_ref() != Some(source)
                || definition.syntax_kind != "typescript.jsx_name.definition"
                || definition.source.span() != proof.tag
                || !own_definition(definition, element, &files)
                || definition.syntactic_text_hash
                    != rootlight_ids::content_hash(proof.name.as_bytes())
                || !native_entity(target, &files, &provenance)
                || target.canonical_name != proof.name
                || target_definition.source != proof.declaration_name
                || !own_definition(target_definition, target, &files)
                || target_definition.syntactic_text_hash
                    != rootlight_ids::content_hash(proof.name.as_bytes())
                || !target.evidence.source.as_ref().is_some_and(|s| {
                    contains(&proof.declaration, s) && contains(s, &proof.declaration_name)
                })
            {
                return None;
            }
            match proof.kind {
                TypeScriptCompilerJsxKind::Component => {
                    if target.kind != EntityKind::Variable
                        || proof.declaration.span().file() != source.span().file()
                        || target.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                    {
                        return None;
                    }
                }
                TypeScriptCompilerJsxKind::Intrinsic => {
                    if target.kind != EntityKind::Field {
                        return None;
                    }
                }
            }
            if !profiles(
                &proof,
                source,
                &request,
                &response,
                &inputs,
                &files,
                cancellation,
            )
            .ok()?
            {
                return None;
            }
            Some(Proof {
                certificate: proof,
                envelope: envelope.clone(),
                element: element.clone(),
                definition: definition.clone(),
                target: target.clone(),
                target_definition: target_definition.clone(),
                compiler: capture.provenance.clone(),
            })
        })();
        if let Some(proof) = selected {
            output.push(proof);
        }
        cancellation.check()?;
    }
    Ok(output)
}

fn request_sources<'a>(
    request: &'a Value,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<BTreeMap<String, (&'a str, FileId)>> {
    let sources = request.get("sources")?.as_array()?;
    if sources.len() != files.len() {
        return None;
    }
    let paths = files
        .values()
        .map(|f| (f.path.as_str(), *f))
        .collect::<BTreeMap<_, _>>();
    let mut inputs = BTreeMap::new();
    for source in sources {
        let path = source.get("path")?.as_str()?;
        let file = paths.get(path)?;
        if source.get("file_id")?.as_str()? != file.id.to_string()
            || source.get("content_hash")?.as_str()? != file.content_hash.to_string()
            || inputs
                .insert(
                    format!("/__rootlight_project__/{path}"),
                    (source.get("text")?.as_str()?, file.id),
                )
                .is_some()
        {
            return None;
        }
    }
    Some(inputs)
}

fn physical(
    range: &Value,
    path: &str,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<SourceSpan> {
    let (text, id) = inputs.get(path)?;
    let file = files.get(id)?;
    let start = usize::try_from(range.get("start")?.as_u64()?).ok()?;
    let end = usize::try_from(range.get("end")?.as_u64()?).ok()?;
    if start >= end || text.get(start..end).is_none() {
        return None;
    }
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
    let start = u64::try_from(offset(start)?).ok()?;
    let end = u64::try_from(offset(end)?).ok()?;
    (end <= file.byte_length)
        .then(|| SourceSpan::new(*id, start, end).ok())
        .flatten()
}

fn profiles(
    proof: &TypeScriptCompilerJsx,
    full: &SourceRef,
    request: &Value,
    response: &Value,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<bool, ResolutionError> {
    let Some(programs) = response["programs"].as_array().filter(|p| p.len() <= 16) else {
        return Ok(false);
    };
    let source_path = format!("/__rootlight_project__/{}", files[&full.span().file()].path);
    let target_path = format!(
        "/__rootlight_project__/{}",
        files[&proof.declaration.span().file()].path
    );
    let mut applicable = BTreeSet::new();
    for program in programs {
        cancellation.check()?;
        let Some(members) = program["source_files"].as_array() else {
            return Ok(false);
        };
        let member = |path: &str| {
            members.iter().any(|m| {
                m["path"] == path
                    && m["origin"] == "project"
                    && inputs.get(path).is_some_and(|(_, id)| {
                        m["file_id"] == id.to_string()
                            && m["content_hash"] == files[id].content_hash.to_string()
                    })
            })
        };
        if !member(&source_path) {
            continue;
        }
        let Some(id) = program["id"].as_str() else {
            return Ok(false);
        };
        if !applicable.insert(id) || !member(&target_path) {
            return Ok(false);
        }
        let Some(profile) = proof.profiles.iter().find(|p| p.id == id) else {
            return Ok(false);
        };
        let Some(options) = program["effective_options"].as_object() else {
            return Ok(false);
        };
        if options.get("jsx").is_some_and(|jsx| jsx != 1)
            || program["effective_options"]["noEmit"] != true
            || rootlight_ids::content_hash(
                &serde_json::to_vec(&program["effective_options"])
                    .map_err(|_| ResolutionError::CountOverflow)?,
            ) != profile.effective_options
            || !request["profiles"].as_array().is_some_and(|profiles| {
                profiles
                    .iter()
                    .any(|p| p["id"] == id && p["config_path"] == program["config_path"])
            })
        {
            return Ok(false);
        }
        let Some(diagnostics) = program["configuration_diagnostics"].as_array() else {
            return Ok(false);
        };
        if diagnostics.iter().any(|d| d["category"] == "error") {
            return Ok(false);
        }
        let start = program["lookup_start"]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok());
        let end = program["configuration_lookup_end"]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok());
        let Some(trace) = start
            .zip(end)
            .and_then(|(s, e)| response["lookups"].as_array()?.get(s..e))
        else {
            return Ok(false);
        };
        let mut configuration = BTreeSet::new();
        for lookup in trace {
            if lookup["outcome"] == "not_admitted" {
                return Ok(false);
            }
            if lookup["operation"] == "read_file" && lookup["outcome"] == "present" {
                let Some((_, file)) = lookup["path"].as_str().and_then(|p| inputs.get(p)) else {
                    return Ok(false);
                };
                if lookup["content_hash"] != files[file].content_hash.to_string() {
                    return Ok(false);
                }
                configuration.insert(*file);
            }
        }
        if configuration
            != profile
                .configuration_sources
                .iter()
                .map(|s| s.span().file())
                .collect()
            || !profile.configuration_sources.iter().all(|s| {
                files.get(&s.span().file()).is_some_and(|f| {
                    current(s, files)
                        && s.span().start_byte() == 0
                        && s.span().end_byte() == f.byte_length
                        && f.path.ends_with(".json")
                })
            })
        {
            return Ok(false);
        }
        let Some(rows) = program["jsx_bindings"]
            .as_array()
            .filter(|rows| rows.len() <= 4096)
        else {
            return Ok(false);
        };
        let matches = rows
            .iter()
            .filter(|row| {
                row["source"] == source_path
                    && physical(&row["element"], &source_path, inputs, files) == Some(full.span())
            })
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Ok(false);
        }
        let row = matches[0];
        let kind = match proof.kind {
            TypeScriptCompilerJsxKind::Component => "component",
            TypeScriptCompilerJsxKind::Intrinsic => "intrinsic",
        };
        if row["kind"] != kind
            || row["name"] != proof.name
            || row["target"]["path"] != target_path
            || physical(&row["tag"], &source_path, inputs, files) != Some(proof.tag)
            || physical(&row["target"]["declaration"], &target_path, inputs, files)
                != Some(proof.declaration.span())
            || physical(&row["target"]["name"], &target_path, inputs, files)
                != Some(proof.declaration_name.span())
        {
            return Ok(false);
        }
    }
    Ok(!applicable.is_empty()
        && applicable == proof.profiles.iter().map(|p| p.id.as_str()).collect())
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
fn native_entity(
    entity: &EntityRecord,
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
) -> bool {
    entity.language == "typescript"
        && entity.evidence.source.as_ref().is_some_and(|s| {
            current(s, files)
                && files
                    .get(&s.span().file())
                    .is_some_and(|f| f.language == "typescript")
                && entity.repository == s.repository()
                && entity.generation == s.generation()
        })
        && provenance.get(&entity.provenance).is_some_and(|p| {
            p.producer_kind == ProducerKind::Parser
                && p.language == "typescript"
                && p.repository == entity.repository
                && p.generation == entity.generation
        })
}
fn own_definition(
    definition: &OccurrenceRecord,
    entity: &EntityRecord,
    files: &BTreeMap<FileId, &FileRecord>,
) -> bool {
    definition.repository == entity.repository
        && definition.generation == entity.generation
        && definition.provenance == entity.provenance
        && definition.file == definition.source.span().file()
        && current(&definition.source, files)
        && definition.evidence.source == entity.evidence.source
        && entity
            .evidence
            .source
            .as_ref()
            .is_some_and(|s| contains(s, &definition.source))
        && definition.enclosing
            == match entity.container {
                Some(ContainerRef::Entity(id)) => Some(id),
                _ => None,
            }
}
fn contains(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
}
