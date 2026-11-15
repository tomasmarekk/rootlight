//! Selected compiler programs bind a computed key to its actual local const.
//! Library Symbol witnesses certify declaration identity without executing the
//! initializer or changing the native Field's identity and lexical ownership.

use super::library_keys::{
    Inputs, Libraries, claim, contains_source, current, edge_current, external, native,
    own_definition, physical, request_libraries, request_sources,
};
use super::*;
use rootlight_ir::{
    EntityFlag, FactRef, NormalizedIrDocument, OccurrenceTarget, RelationEndpoint, SourceRef,
    TypeScriptCompilerLocalKey, decode_typescript_compiler_local_key_envelope,
};
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) const RULE: &str = "typescript-compiler-local-key-v1.host-selected-programs";

pub(crate) struct Proof {
    pub(crate) certificate: TypeScriptCompilerLocalKey,
    pub(crate) envelope: ExtensionEnvelope,
    pub(crate) field: EntityRecord,
    pub(crate) reference: OccurrenceRecord,
    pub(crate) target: EntityRecord,
    pub(crate) compiler: ProvenanceRecord,
    pub(crate) native_parents: Vec<FactRef>,
}

pub(crate) fn required_work(
    document: &NormalizedIrDocument,
    preparation: &ExtensionPreparation,
) -> Result<usize, ResolutionError> {
    preparation.check_frame(&document.extensions)?;
    if preparation.local_keys.is_empty() {
        return Ok(0);
    }
    [
        document.files.len(),
        document.entities.len(),
        document.provenance.len(),
        document.relations.len(),
    ]
    .into_iter()
    .try_fold(preparation.local_key_work()?, |work, size| {
        work.checked_add(size).ok_or(ResolutionError::CountOverflow)
    })
}

pub(crate) fn select(
    document: &NormalizedIrDocument,
    preparation: &Preparation,
    cancellation: &Cancellation,
) -> Result<Vec<Proof>, ResolutionError> {
    preparation.extensions.check_frame(&document.extensions)?;
    preparation
        .occurrences
        .as_ref()
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?
        .check_frame(&document.occurrences)?;
    let frame = super::SelectionFrame::build_with_contains(document, true, cancellation)?;
    let Some(capture) = preparation.extensions.capture(
        &frame.files,
        &frame.provenance,
        &document.extensions,
        cancellation,
    )?
    else {
        return Ok(Vec::new());
    };
    select_with_frame(document, preparation, &frame, capture, cancellation)
}

pub(super) fn select_with_frame(
    document: &NormalizedIrDocument,
    preparation: &Preparation,
    frame: &super::SelectionFrame<'_>,
    capture: &super::compiler::Capture,
    cancellation: &Cancellation,
) -> Result<Vec<Proof>, ResolutionError> {
    frame.check(document)?;
    let occurrences = preparation
        .occurrences
        .as_ref()
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    occurrences.check_frame(&document.occurrences)?;
    let preparation = &preparation.extensions;
    preparation.check_frame(&document.extensions)?;
    if preparation.local_keys.is_empty() {
        return Ok(Vec::new());
    }
    let Some((request, response)) = capture.json.get_or_init(|| {
        serde_json::from_slice::<Value>(&capture.request)
            .ok()
            .zip(serde_json::from_slice::<Value>(&capture.response).ok())
    }) else {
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
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
    {
        return Ok(Vec::new());
    }
    let files = &frame.files;
    let entities = &frame.entities;
    let provenance = &frame.provenance;
    let Some(inputs) = request_sources(request, files) else {
        return Ok(Vec::new());
    };
    let Some(libraries) = request_libraries(request) else {
        return Ok(Vec::new());
    };
    let inventory =
        match rootlight_ir::typescript_compiler_module_inventory(&document.files, || {
            cancellation.check().is_ok()
        }) {
            Ok(value) => value,
            Err(_) => {
                cancellation.check()?;
                return Ok(Vec::new());
            }
        };
    let envelopes = preparation.records(
        &preparation.local_keys,
        &document.extensions,
        rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE,
    )?;
    let mut decoded = Vec::new();
    let mut fields = BTreeMap::new();
    let mut uses = BTreeMap::new();
    for envelope in envelopes {
        cancellation.check()?;
        let proof = decode_typescript_compiler_local_key_envelope(envelope).ok();
        if let Some(proof) = &proof {
            fields
                .entry(proof.field)
                .and_modify(|value| *value = false)
                .or_insert(true);
            uses.entry(proof.key_use)
                .and_modify(|value| *value = false)
                .or_insert(true);
        }
        decoded.push((envelope, proof));
    }
    let mut output = Vec::new();
    for (envelope, proof) in decoded {
        cancellation.check()?;
        let Some(proof) = proof else { continue };
        let selected = (|| {
            let full = envelope.evidence.source.as_ref()?;
            let field = *entities.get(&proof.field)?;
            let target = *entities.get(&proof.target)?;
            let definition = occurrences.definition(field.id, &document.occurrences)?;
            let target_definition = occurrences.definition(target.id, &document.occurrences)?;
            let reference = occurrences.lexical_reference(proof.key_use, &document.occurrences)?;
            if frame.related_occurrences.contains(&reference.id) {
                return None;
            }
            let ContainerRef::Entity(owner) = field.container? else {
                return None;
            };
            let owner = *entities.get(&owner)?;
            let owner_definition = occurrences.definition(owner.id, &document.occurrences)?;
            let edge = *frame.contains.get(&field.id)?.as_ref()?;
            let owner_edge = *frame.contains.get(&owner.id)?.as_ref()?;
            let mut parents = capture.parents.clone();
            parents.extend([
                FactRef::Entity(field.id),
                FactRef::Entity(target.id),
                FactRef::File(full.span().file()),
            ]);
            parents.extend(proof.profiles.iter().flat_map(|profile| {
                profile
                    .configuration_sources
                    .iter()
                    .map(|source| FactRef::File(source.span().file()))
            }));
            if fields.get(&field.id) != Some(&true)
                || uses.get(&proof.key_use) != Some(&true)
                || proof.inventory != inventory
                || envelope.provenance != capture.provenance.id
                || envelope.repository != capture.provenance.repository
                || envelope.generation != capture.provenance.generation
                || proof.context != capture.provenance.producer.configuration_hash()
                || proof.context != capture.provenance.build_context.digest()
                || proof.bundle != capture.provenance.binary_digest
                || envelope
                    .evidence
                    .derivation
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>()
                    != parents
                || !current(full, files)
                || !native(field, files, provenance)
                || field.kind != EntityKind::Field
                || field.canonical_name != "<computed-property>"
                || field.flags != [EntityFlag::Synthetic]
                || field.evidence.source.as_ref() != Some(full)
                || definition.syntax_kind != "typescript.source_object_computed_field.definition"
                || definition.source.span() != proof.bracketed_name
                || definition.syntactic_text_hash
                    != rootlight_ids::content_hash(field.display_name.as_bytes())
                || !own_definition(definition, field, files)
                || !native(owner, files, provenance)
                || owner.kind != EntityKind::Struct
                || owner.canonical_name != "<object-literal>"
                || owner.flags != [EntityFlag::Synthetic]
                || owner.container != Some(ContainerRef::File(full.span().file()))
                || owner.provenance != field.provenance
                || !owner.evidence.source.as_ref().is_some_and(|source| {
                    contains_source(source, full) && source.span() != full.span()
                })
                || owner_definition.syntax_kind != "typescript.source_object_shape.definition"
                || !own_definition(owner_definition, owner, files)
                || !edge_current(edge, RelationEndpoint::Entity(owner.id), field)
                || !edge_current(
                    owner_edge,
                    RelationEndpoint::File(full.span().file()),
                    owner,
                )
                || !native(target, files, provenance)
                || target.kind != EntityKind::Variable
                || target.flags.contains(&EntityFlag::Synthetic)
                || target.canonical_name != proof.name
                || !target.evidence.source.as_ref().is_some_and(|source| {
                    contains_source(&proof.declaration, source)
                        && contains_source(source, &proof.declaration_name)
                })
                || target_definition.syntax_kind != "typescript.identifier.definition"
                || target_definition.source != proof.declaration_name
                || !own_definition(target_definition, target, files)
                || target_definition.syntactic_text_hash
                    != rootlight_ids::content_hash(proof.name.as_bytes())
                || reference.source.span() != proof.key_use
                || reference.file != full.span().file()
                || reference.provenance != field.provenance
                || reference.repository != field.repository
                || reference.generation != field.generation
                || reference.evidence.source.as_ref() != Some(&reference.source)
                || reference.syntactic_text_hash
                    != rootlight_ids::content_hash(proof.name.as_bytes())
                || matches!(reference.target, OccurrenceTarget::Resolved { .. })
                || !contains_source(&definition.source, &reference.source)
            {
                return None;
            }
            for source in [
                &proof.declaration,
                &proof.declaration_name,
                &proof.initializer,
                &proof.callee,
            ] {
                if !current(source, files) || source.span().file() != full.span().file() {
                    return None;
                }
            }
            let field_claim = claim(field, preparation, &document.extensions)?;
            let owner_claim = claim(owner, preparation, &document.extensions)?;
            let target_claim = claim(target, preparation, &document.extensions)?;
            if !profiles(
                &proof,
                full,
                request,
                response,
                (&inputs, &libraries, files),
                cancellation,
            )
            .ok()?
            {
                return None;
            }
            Some(Proof {
                certificate: proof,
                envelope: envelope.clone(),
                field: field.clone(),
                reference: reference.clone(),
                target: target.clone(),
                compiler: capture.provenance.clone(),
                native_parents: vec![
                    FactRef::Fact(definition.id),
                    FactRef::Fact(target_definition.id),
                    FactRef::Entity(owner.id),
                    FactRef::Fact(owner_definition.id),
                    FactRef::Fact(edge.id),
                    FactRef::Fact(owner_edge.id),
                    FactRef::Fact(field_claim.id),
                    FactRef::Fact(owner_claim.id),
                    FactRef::Fact(target_claim.id),
                ],
            })
        })();
        if let Some(proof) = selected {
            output.push(proof)
        }
        cancellation.check()?;
    }
    Ok(output)
}

fn profiles(
    proof: &TypeScriptCompilerLocalKey,
    full: &SourceRef,
    request: &Value,
    response: &Value,
    sources: (&Inputs<'_>, &Libraries<'_>, &BTreeMap<FileId, &FileRecord>),
    cancellation: &Cancellation,
) -> Result<bool, ResolutionError> {
    let (inputs, libraries, files) = sources;
    if external(&proof.receiver_declaration, libraries).is_none()
        || external(&proof.receiver_name, libraries) != Some("Symbol")
        || external(&proof.receiver_type, libraries) != Some("SymbolConstructor")
    {
        return Ok(false);
    }
    let Some(programs) = response["programs"]
        .as_array()
        .filter(|rows| !rows.is_empty() && rows.len() <= 16)
    else {
        return Ok(false);
    };
    let Some(requested) = request["profiles"]
        .as_array()
        .filter(|rows| rows.len() == programs.len())
    else {
        return Ok(false);
    };
    let source_path = format!("/__rootlight_project__/{}", files[&full.span().file()].path);
    let mut applicable = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for program in programs {
        cancellation.check()?;
        let Some(id) = program["id"].as_str() else {
            return Ok(false);
        };
        if !seen.insert(id)
            || requested
                .iter()
                .filter(|row| row["id"] == id && row["config_path"] == program["config_path"])
                .count()
                != 1
        {
            return Ok(false);
        }
        let Some(members) = program["source_files"]
            .as_array()
            .filter(|rows| rows.len() <= 8192)
        else {
            return Ok(false);
        };
        let mut paths = BTreeSet::new();
        let mut source_member = false;
        let mut receiver_member = false;
        for member in members {
            cancellation.check()?;
            let Some(path) = member["path"].as_str() else {
                return Ok(false);
            };
            if !paths.insert(path) {
                return Ok(false);
            }
            let valid = match member["origin"].as_str() {
                Some("project") => inputs.get(path).is_some_and(|(_, file)| {
                    member["file_id"] == file.to_string()
                        && member["content_hash"] == files[file].content_hash.to_string()
                }),
                Some("compiler_library") => libraries.get(path).is_some_and(|(_, hash)| {
                    member.get("file_id").is_none() && member["content_hash"] == hash.to_string()
                }),
                _ => false,
            };
            if !valid {
                return Ok(false);
            }
            source_member |= path == source_path;
            receiver_member |= path == proof.receiver_declaration.path
                && member["origin"] == "compiler_library"
                && member["content_hash"] == proof.receiver_declaration.content_hash.to_string();
        }
        if !source_member {
            continue;
        }
        if !receiver_member || !applicable.insert(id) {
            return Ok(false);
        }
        let Some(profile) = proof.profiles.iter().find(|profile| profile.id == id) else {
            return Ok(false);
        };
        if !program["effective_options"].is_object()
            || rootlight_ids::content_hash(
                &serde_json::to_vec(&program["effective_options"])
                    .map_err(|_| ResolutionError::CountOverflow)?,
            ) != profile.effective_options
        {
            return Ok(false);
        }
        let Some(diagnostics) = program["configuration_diagnostics"].as_array() else {
            return Ok(false);
        };
        if diagnostics
            .iter()
            .any(|diagnostic| diagnostic["category"] == "error")
        {
            return Ok(false);
        }
        let trace = program["lookup_start"]
            .as_u64()
            .zip(program["configuration_lookup_end"].as_u64())
            .and_then(|(start, end)| {
                response["lookups"]
                    .as_array()?
                    .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
            });
        let Some(trace) = trace else { return Ok(false) };
        let mut configuration = BTreeSet::new();
        for lookup in trace {
            if lookup["outcome"] == "not_admitted" {
                return Ok(false);
            }
            if lookup["operation"] == "read_file" && lookup["outcome"] == "present" {
                let Some((_, file)) = lookup["path"].as_str().and_then(|path| inputs.get(path))
                else {
                    return Ok(false);
                };
                if lookup["content_hash"] != files[file].content_hash.to_string() {
                    return Ok(false);
                }
                configuration.insert(*file);
            }
        }
        if configuration.is_empty()
            || configuration
                != profile
                    .configuration_sources
                    .iter()
                    .map(|source| source.span().file())
                    .collect()
            || !program["config_path"].as_str().is_some_and(|path| {
                inputs
                    .get(&format!("/__rootlight_project__/{path}"))
                    .is_some_and(|(_, file)| configuration.contains(file))
            })
            || !profile.configuration_sources.iter().all(|source| {
                current(source, files)
                    && source.span().start_byte() == 0
                    && source.span().end_byte() == files[&source.span().file()].byte_length
                    && files[&source.span().file()].path.ends_with(".json")
            })
        {
            return Ok(false);
        }
        let Some(rows) = program["local_keys"]
            .as_array()
            .filter(|rows| rows.len() <= 4096)
        else {
            return Ok(false);
        };
        let matching = rows
            .iter()
            .filter(|row| {
                row["source"] == source_path
                    && physical(&row["property"], &source_path, inputs, files) == Some(full.span())
            })
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            return Ok(false);
        }
        let row = matching[0];
        for (field, span) in [
            ("bracketed_name", proof.bracketed_name),
            ("key_use", proof.key_use),
            ("declaration", proof.declaration.span()),
            ("declaration_name", proof.declaration_name.span()),
            ("initializer", proof.initializer.span()),
            ("callee", proof.callee.span()),
        ] {
            if physical(&row[field], &source_path, inputs, files) != Some(span) {
                return Ok(false);
            }
        }
        let external_range = |field: &str, span: &rootlight_ir::TypeScriptCompilerLibrarySpan| {
            row["receiver_target"][field]["start"].as_u64() == Some(span.start)
                && row["receiver_target"][field]["end"].as_u64() == Some(span.end)
        };
        if row["name"] != proof.name
            || row["receiver_target"]["path"] != proof.receiver_declaration.path
            || !external_range("declaration", &proof.receiver_declaration)
            || !external_range("name", &proof.receiver_name)
            || !external_range("annotation", &proof.receiver_type)
        {
            return Ok(false);
        }
        let (text, _) = inputs[&source_path];
        let slice = |field: &str| {
            row[field]["start"]
                .as_u64()
                .zip(row[field]["end"].as_u64())
                .and_then(|(start, end)| {
                    text.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
                })
        };
        if slice("key_use") != Some(proof.name.as_str())
            || slice("declaration_name") != Some(proof.name.as_str())
            || slice("callee") != Some("Symbol")
        {
            return Ok(false);
        }
    }
    Ok(!applicable.is_empty()
        && applicable
            == proof
                .profiles
                .iter()
                .map(|profile| profile.id.as_str())
                .collect())
}
