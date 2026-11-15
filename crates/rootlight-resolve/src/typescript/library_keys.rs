//! Compiler-library keys discharge one native object's opaque-key obligation.
//! Captured library bytes remain external witnesses, never indexed entities;
//! ordinary key/value references retain their independent native authority.

use super::*;
use rootlight_ir::{
    EntityFlag, FactRef, NormalizedIrDocument, RelationEndpoint, RelationPredicate, RelationRecord,
    SourceRef, TypeScriptCompilerLibraryKey, TypeScriptCompilerLibrarySpan,
    decode_typescript_compiler_library_key_envelope,
};
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) const RULE: &str = "typescript-compiler-library-key-v1.host-selected-programs";
const NAME: &str = "typescript.source_object_computed_field.definition";

pub(crate) struct Proof {
    pub(crate) certificate: TypeScriptCompilerLibraryKey,
    pub(crate) envelope: ExtensionEnvelope,
    pub(crate) field: EntityRecord,
    pub(crate) definition: OccurrenceRecord,
    pub(crate) contains: RelationRecord,
    pub(crate) compiler: ProvenanceRecord,
    pub(crate) native_parents: Vec<FactRef>,
}

pub(crate) fn required_work(
    document: &NormalizedIrDocument,
    preparation: &ExtensionPreparation,
) -> Result<usize, ResolutionError> {
    preparation.check_frame(&document.extensions)?;
    if preparation.library_keys.is_empty() {
        return Ok(0);
    }
    [
        document.files.len(),
        document.entities.len(),
        document.provenance.len(),
        document.relations.len(),
    ]
    .into_iter()
    .try_fold(preparation.library_key_work()?, |total, size| {
        total
            .checked_add(size)
            .ok_or(ResolutionError::CountOverflow)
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
    let frame = super::SelectionFrame::build(document, cancellation)?;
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
    let files = &frame.files;
    let entities = &frame.entities;
    let provenance = &frame.provenance;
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
            Ok(hash) => hash,
            Err(_) => {
                cancellation.check()?;
                return Ok(Vec::new());
            }
        };
    let mut contains = BTreeMap::new();
    for relation in &document.relations {
        cancellation.check()?;
        if relation.predicate == RelationPredicate::Contains
            && let RelationEndpoint::Entity(symbol) = relation.object
        {
            contains
                .entry(symbol)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(relation));
        }
    }
    let envelopes = preparation.records(
        &preparation.library_keys,
        &document.extensions,
        rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE,
    )?;
    let mut decoded = Vec::new();
    for envelope in envelopes {
        cancellation.check()?;
        decoded.push((
            envelope,
            decode_typescript_compiler_library_key_envelope(envelope).ok(),
        ));
    }
    let mut sites = BTreeMap::new();
    let mut symbols = BTreeMap::new();
    for (envelope, proof) in &decoded {
        if let Some(source) = &envelope.evidence.source {
            sites
                .entry(source.span())
                .and_modify(|entry| *entry = false)
                .or_insert(true);
        }
        if let Some(proof) = proof {
            symbols
                .entry(proof.field)
                .and_modify(|entry| *entry = false)
                .or_insert(true);
        }
    }
    let mut output = Vec::new();
    for (envelope, proof) in decoded {
        cancellation.check()?;
        let Some(proof) = proof else {
            continue;
        };
        let selected = (|| {
            let source = envelope.evidence.source.as_ref()?;
            let field = *entities.get(&proof.field)?;
            let definition = occurrences.definition(field.id, &document.occurrences)?;
            let ContainerRef::Entity(owner) = field.container? else {
                return None;
            };
            let owner = *entities.get(&owner)?;
            let edge = *contains.get(&field.id)?.as_ref()?;
            let owner_edge = *contains.get(&owner.id)?.as_ref()?;
            let owner_definition = occurrences.definition(owner.id, &document.occurrences)?;
            let mut parents = capture.parents.clone();
            parents.extend([
                FactRef::Entity(field.id),
                FactRef::File(source.span().file()),
            ]);
            parents.extend(proof.profiles.iter().flat_map(|profile| {
                profile
                    .configuration_sources
                    .iter()
                    .map(|source| FactRef::File(source.span().file()))
            }));
            if sites.get(&source.span()) != Some(&true)
                || symbols.get(&field.id) != Some(&true)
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
                || !current(source, files)
                || !native(field, files, provenance)
                || field.kind != EntityKind::Field
                || field.canonical_name != "<computed-property>"
                || field.flags != [EntityFlag::Synthetic]
                || field.evidence.source.as_ref() != Some(source)
                || definition.syntax_kind != NAME
                || definition.source.span() != proof.bracketed_name
                || definition.syntactic_text_hash
                    != rootlight_ids::content_hash(field.display_name.as_bytes())
                || !own_definition(definition, field, files)
                || !native(owner, files, provenance)
                || owner.kind != EntityKind::Struct
                || owner.canonical_name != "<object-literal>"
                || owner.flags != [EntityFlag::Synthetic]
                || owner.container != Some(ContainerRef::File(source.span().file()))
                || owner.provenance != field.provenance
                || !owner.evidence.source.as_ref().is_some_and(|outer| {
                    contains_source(outer, source) && outer.span() != source.span()
                })
                || owner_definition.syntax_kind != "typescript.source_object_shape.definition"
                || !own_definition(owner_definition, owner, files)
                || owner_definition.source != *owner.evidence.source.as_ref()?
                || !edge_current(edge, RelationEndpoint::Entity(owner.id), field)
                || !edge_current(
                    owner_edge,
                    RelationEndpoint::File(source.span().file()),
                    owner,
                )
            {
                return None;
            }
            let field_claim = claim(field, preparation, &document.extensions)?;
            let owner_claim = claim(owner, preparation, &document.extensions)?;
            if !profiles(
                &proof,
                source,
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
                definition: definition.clone(),
                contains: edge.clone(),
                compiler: capture.provenance.clone(),
                native_parents: vec![
                    FactRef::Entity(owner.id),
                    FactRef::Fact(owner_definition.id),
                    FactRef::Fact(owner_edge.id),
                    FactRef::Fact(field_claim.id),
                    FactRef::Fact(owner_claim.id),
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

type Inputs<'a> = BTreeMap<String, (&'a str, FileId)>;
type Libraries<'a> = BTreeMap<String, (&'a str, ContentHash)>;

fn request_sources<'a>(
    request: &'a Value,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<Inputs<'a>> {
    let rows = request["sources"].as_array()?;
    if rows.len() != files.len() {
        return None;
    }
    let paths = files
        .values()
        .map(|file| (file.path.as_str(), *file))
        .collect::<BTreeMap<_, _>>();
    let mut output = BTreeMap::new();
    for row in rows {
        let path = row["path"].as_str()?;
        let file = *paths.get(path)?;
        let text = row["text"].as_str()?;
        let bytes = match file.encoding.as_str() {
            "utf-8" => text.as_bytes().to_vec(),
            "utf-16le" => std::iter::once(0xfeff)
                .chain(text.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect(),
            "utf-16be" => std::iter::once(0xfeff)
                .chain(text.encode_utf16())
                .flat_map(u16::to_be_bytes)
                .collect(),
            _ => return None,
        };
        if row["file_id"] != file.id.to_string()
            || row["content_hash"] != file.content_hash.to_string()
            || rootlight_ids::content_hash(&bytes) != file.content_hash
            || u64::try_from(bytes.len()).ok()? != file.byte_length
            || output
                .insert(format!("/__rootlight_project__/{path}"), (text, file.id))
                .is_some()
        {
            return None;
        }
    }
    Some(output)
}

fn request_libraries(request: &Value) -> Option<Libraries<'_>> {
    let rows = request["libraries"].as_array()?;
    if rows.len() > 512 {
        return None;
    }
    let mut output = BTreeMap::new();
    for row in rows {
        let path = row["path"].as_str()?;
        let text = row["text"].as_str()?;
        if !path.starts_with("lib/")
            || !path.ends_with(".d.ts")
            || path
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
            || path.contains(['\\', '\0'])
            || text.len() > 1024 * 1024
        {
            return None;
        }
        let hash = rootlight_ids::content_hash(text.as_bytes());
        if row["content_hash"] != hash.to_string()
            || output
                .insert(format!("/__rootlight_tool__/{path}"), (text, hash))
                .is_some()
        {
            return None;
        }
    }
    Some(output)
}

fn external<'a>(
    span: &TypeScriptCompilerLibrarySpan,
    libraries: &'a Libraries<'_>,
) -> Option<&'a str> {
    let (text, hash) = libraries.get(&span.path)?;
    if *hash != span.content_hash {
        return None;
    }
    text.get(usize::try_from(span.start).ok()?..usize::try_from(span.end).ok()?)
        .filter(|text| !text.is_empty())
}

fn physical(
    range: &Value,
    path: &str,
    inputs: &Inputs<'_>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<SourceSpan> {
    let (text, id) = inputs.get(path)?;
    let start = usize::try_from(range["start"].as_u64()?).ok()?;
    let end = usize::try_from(range["end"].as_u64()?).ok()?;
    text.get(start..end).filter(|text| !text.is_empty())?;
    let offset = |at| match files[id].encoding.as_str() {
        "utf-8" => Some(at),
        "utf-16le" | "utf-16be" => text
            .get(..at)?
            .encode_utf16()
            .count()
            .checked_mul(2)?
            .checked_add(2),
        _ => None,
    };
    SourceSpan::new(
        *id,
        u64::try_from(offset(start)?).ok()?,
        u64::try_from(offset(end)?).ok()?,
    )
    .ok()
}

fn profiles(
    proof: &TypeScriptCompilerLibraryKey,
    full: &SourceRef,
    request: &Value,
    response: &Value,
    sources: (&Inputs<'_>, &Libraries<'_>, &BTreeMap<FileId, &FileRecord>),
    cancellation: &Cancellation,
) -> Result<bool, ResolutionError> {
    let (inputs, libraries, files) = sources;
    let Some(programs) = response["programs"]
        .as_array()
        .filter(|programs| !programs.is_empty() && programs.len() <= 16)
    else {
        return Ok(false);
    };
    let Some(requested) = request["profiles"]
        .as_array()
        .filter(|profiles| profiles.len() == programs.len())
    else {
        return Ok(false);
    };
    let source_path = format!("/__rootlight_project__/{}", files[&full.span().file()].path);
    if external(&proof.receiver_name, libraries) != Some("Symbol")
        || external(&proof.receiver_type, libraries) != Some("SymbolConstructor")
        || external(&proof.declaration_name, libraries) != Some(proof.name.as_str())
        || external(&proof.unique_symbol_annotation, libraries) != Some("unique symbol")
        || external(&proof.receiver_declaration, libraries).is_none()
        || external(&proof.declaration, libraries).is_none()
    {
        return Ok(false);
    }
    let mut applicable = BTreeSet::new();
    let mut programs_seen = BTreeSet::new();
    for program in programs {
        cancellation.check()?;
        let Some(id) = program["id"].as_str() else {
            return Ok(false);
        };
        if !programs_seen.insert(id)
            || requested
                .iter()
                .filter(|profile| {
                    profile["id"] == id && profile["config_path"] == program["config_path"]
                })
                .count()
                != 1
        {
            return Ok(false);
        }
        let Some(members) = program["source_files"]
            .as_array()
            .filter(|members| members.len() <= 8192)
        else {
            return Ok(false);
        };
        let mut member_paths = BTreeSet::new();
        for member in members {
            cancellation.check()?;
            let Some(path) = member["path"].as_str() else {
                return Ok(false);
            };
            let valid = match member["origin"].as_str() {
                Some("project") => inputs.get(path).is_some_and(|(_, id)| {
                    member["file_id"] == id.to_string()
                        && member["content_hash"] == files[id].content_hash.to_string()
                }),
                Some("compiler_library") => libraries.get(path).is_some_and(|(_, hash)| {
                    member.get("file_id").is_none() && member["content_hash"] == hash.to_string()
                }),
                _ => false,
            };
            if !valid || !member_paths.insert(path) {
                return Ok(false);
            }
        }
        let project_member = |path: &str| {
            members
                .iter()
                .filter(|member| {
                    member["path"] == path
                        && member["origin"] == "project"
                        && inputs.get(path).is_some_and(|(_, file)| {
                            member["file_id"] == file.to_string()
                                && member["content_hash"] == files[file].content_hash.to_string()
                        })
                })
                .count()
        };
        let source_members = project_member(&source_path);
        if source_members == 0 {
            continue;
        }
        if source_members != 1 || !applicable.insert(id) {
            return Ok(false);
        }
        let Some(profile) = proof.profiles.iter().find(|profile| profile.id == id) else {
            return Ok(false);
        };
        let library_member = |span: &TypeScriptCompilerLibrarySpan| {
            members
                .iter()
                .filter(|member| {
                    member["path"] == span.path
                        && member["origin"] == "compiler_library"
                        && member.get("file_id").is_none()
                        && member["content_hash"] == span.content_hash.to_string()
                })
                .count()
                == 1
        };
        if !library_member(&proof.receiver_declaration)
            || !library_member(&proof.declaration)
            || !program["effective_options"].is_object()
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
        let trace = program["lookup_start"].as_u64().and_then(|start| {
            program["configuration_lookup_end"]
                .as_u64()
                .and_then(|end| {
                    response["lookups"]
                        .as_array()?
                        .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
                })
        });
        let Some(trace) = trace else { return Ok(false) };
        let mut configuration = BTreeSet::new();
        for lookup in trace {
            cancellation.check()?;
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
            || !program["config_path"].as_str().is_some_and(|path| {
                inputs
                    .get(&format!("/__rootlight_project__/{path}"))
                    .is_some_and(|(_, file)| configuration.contains(file))
            })
            || configuration
                != profile
                    .configuration_sources
                    .iter()
                    .map(|source| source.span().file())
                    .collect()
            || !profile.configuration_sources.iter().all(|source| {
                current(source, files)
                    && source.span().start_byte() == 0
                    && source.span().end_byte() == files[&source.span().file()].byte_length
                    && files[&source.span().file()].path.ends_with(".json")
            })
        {
            return Ok(false);
        }
        let Some(rows) = program["library_keys"]
            .as_array()
            .filter(|rows| rows.len() <= 4096)
        else {
            return Ok(false);
        };
        let matches = rows
            .iter()
            .filter(|row| {
                row["source"] == source_path
                    && physical(&row["property"], &source_path, inputs, files) == Some(full.span())
            })
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Ok(false);
        }
        let row = matches[0];
        let external_range = |value: &Value, span: &TypeScriptCompilerLibrarySpan| {
            value["start"].as_u64() == Some(span.start) && value["end"].as_u64() == Some(span.end)
        };
        if row["name"] != proof.name
            || physical(&row["bracketed_name"], &source_path, inputs, files)
                != Some(proof.bracketed_name)
            || physical(&row["receiver"], &source_path, inputs, files) != Some(proof.receiver)
            || physical(&row["member"], &source_path, inputs, files) != Some(proof.member)
            || row["receiver_target"]["path"] != proof.receiver_declaration.path
            || !external_range(
                &row["receiver_target"]["declaration"],
                &proof.receiver_declaration,
            )
            || !external_range(&row["receiver_target"]["name"], &proof.receiver_name)
            || !external_range(&row["receiver_target"]["annotation"], &proof.receiver_type)
            || row["target"]["path"] != proof.declaration.path
            || !external_range(&row["target"]["declaration"], &proof.declaration)
            || !external_range(&row["target"]["name"], &proof.declaration_name)
            || !external_range(
                &row["target"]["annotation"],
                &proof.unique_symbol_annotation,
            )
        {
            return Ok(false);
        }
        let (text, _) = inputs[&source_path];
        let Some(receiver) = row["receiver"]["start"]
            .as_u64()
            .zip(row["receiver"]["end"].as_u64())
            .and_then(|(start, end)| {
                text.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
            })
        else {
            return Ok(false);
        };
        let Some(member) = row["member"]["start"]
            .as_u64()
            .zip(row["member"]["end"].as_u64())
            .and_then(|(start, end)| {
                text.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
            })
        else {
            return Ok(false);
        };
        if receiver != "Symbol" || member != proof.name {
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

fn current(source: &SourceRef, files: &BTreeMap<FileId, &FileRecord>) -> bool {
    files.get(&source.span().file()).is_some_and(|file| {
        file.repository == source.repository()
            && file.generation == source.generation()
            && file.content_hash == source.content_hash()
            && source.span().start_byte() < source.span().end_byte()
            && source.span().end_byte() <= file.byte_length
    })
}
fn native(
    entity: &EntityRecord,
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
) -> bool {
    entity.language == "typescript"
        && entity.evidence.source.as_ref().is_some_and(|source| {
            current(source, files)
                && files[&source.span().file()].language == "typescript"
                && source.repository() == entity.repository
                && source.generation() == entity.generation
        })
        && provenance.get(&entity.provenance).is_some_and(|record| {
            record.producer_kind == ProducerKind::Parser
                && record.language == "typescript"
                && record.repository == entity.repository
                && record.generation == entity.generation
        })
}
fn contains_source(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().start_byte() < inner.span().end_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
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
            .is_some_and(|full| contains_source(full, &definition.source))
        && definition.enclosing
            == match entity.container {
                Some(ContainerRef::Entity(id)) => Some(id),
                _ => None,
            }
}
fn edge_current(edge: &RelationRecord, parent: RelationEndpoint, entity: &EntityRecord) -> bool {
    edge.subject == parent
        && edge.object == RelationEndpoint::Entity(entity.id)
        && edge.predicate == RelationPredicate::Contains
        && edge.provenance == entity.provenance
        && edge.repository == entity.repository
        && edge.generation == entity.generation
        && edge.evidence.source == entity.evidence.source
        && edge.evidence_kind == rootlight_ir::EvidenceKind::Syntax
}
fn claim<'a>(
    entity: &EntityRecord,
    preparation: &ExtensionPreparation,
    extensions: &'a [ExtensionEnvelope],
) -> Option<&'a ExtensionEnvelope> {
    let witness = preparation.claims.get(&entity.id)?.as_ref()?;
    let envelope = preparation
        .get(
            *witness,
            extensions,
            rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE,
        )
        .ok()?;
    let claim = rootlight_ir::decode_symbol_identity_claim_envelope(envelope).ok()?;
    (envelope.repository == entity.repository
        && envelope.generation == entity.generation
        && envelope.provenance == entity.provenance
        && envelope.evidence.source == entity.evidence.source
        && claim.symbol == entity.id
        && claim.repository == entity.repository
        && claim.language == entity.language
        && claim.kind == entity.kind
        && claim.container == entity.container
        && claim.declared_identity == entity.canonical_name
        && claim.derived_symbol() == entity.id)
        .then_some(envelope)
}
