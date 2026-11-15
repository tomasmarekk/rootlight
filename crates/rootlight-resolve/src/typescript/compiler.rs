//! Admission of first-party compiler module certificates into native import lookup.
//! Packet integrity and current whole-file witnesses are checked before selection;
//! the resulting authority is limited to the host-selected compiler programs.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_ir::{
    FactRef, SourceRef, TypeScriptCompilerModule, TypeScriptCompilerModuleLookup,
    TypeScriptCompilerModuleLookupOutcome, TypeScriptProgramCaptureKind,
};

use super::*;

const CAPTURE_NAME: &str = "rootlight-typescript-program";
const CAPTURE_RULE: &str = "typescript.compiler-program-capture/1";
const PROJECT: &str = "/__rootlight_project__";
const TOOL: &str = "/__rootlight_tool__";

#[derive(Clone, Copy)]
pub(crate) struct Evidence<'a> {
    pub(crate) envelope: &'a ExtensionEnvelope,
}

pub(super) struct Selection<'a> {
    pub(super) target: &'a EntityRecord,
    pub(super) file: &'a FileRecord,
    pub(super) evidence: Evidence<'a>,
}

pub(super) struct Capture {
    pub(super) provenance: ProvenanceRecord,
    pub(super) parents: BTreeSet<FactRef>,
    pub(super) inputs: BTreeSet<FileId>,
    files: BTreeMap<FileId, FileRecord>,
    chunks: Vec<(super::extensions::Witness, ContentHash)>,
    pub(super) request: Vec<u8>,
    pub(super) response: Vec<u8>,
    pub(super) json: std::cell::OnceCell<Option<(serde_json::Value, serde_json::Value)>>,
}

pub(super) fn build<'a>(
    index: &mut TypeScriptIndex<'a>,
    files: &BTreeMap<FileId, &'a FileRecord>,
    entities: &BTreeMap<SymbolId, &'a EntityRecord>,
    provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
    extensions: &'a [ExtensionEnvelope],
    preparation: &super::ExtensionPreparation,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    if preparation.modules.is_empty() {
        return Ok(());
    }
    let Some(capture) = preparation.capture(files, provenance, extensions, cancellation)? else {
        return Ok(());
    };
    let current_files = files
        .values()
        .map(|file| (**file).clone())
        .collect::<Vec<_>>();
    let inventory = match rootlight_ir::typescript_compiler_module_inventory(&current_files, || {
        cancellation.check().is_ok()
    }) {
        Ok(inventory) => inventory,
        Err(_) => {
            cancellation.check()?;
            return Ok(());
        }
    };
    index.charge(files.len())?;
    let mut modules = BTreeMap::<FileId, Option<&EntityRecord>>::new();
    for entity in entities
        .values()
        .copied()
        .filter(|entity| entity.kind == EntityKind::Module && entity.language == "typescript")
    {
        cancellation.check()?;
        if let Some(ContainerRef::File(file)) = entity.container {
            modules
                .entry(file)
                .and_modify(|entry| *entry = None)
                .or_insert(module_is_current(entity, file, files, provenance).then_some(entity));
        }
    }
    for envelope in preparation.records(
        &preparation.modules,
        extensions,
        rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE,
    )? {
        cancellation.check()?;
        index.charge(1 + envelope.payload.len().div_ceil(4096))?;
        let Some(source) = envelope.evidence.source.as_ref() else {
            continue;
        };
        let decoded = rootlight_ir::decode_typescript_compiler_module_envelope(envelope).ok();
        if let Some(proof) = &decoded {
            let operations = proof.profiles.iter().try_fold(0_usize, |total, profile| {
                total
                    .checked_add(profile.lookups.len())
                    .and_then(|total| total.checked_add(profile.configuration_sources.len()))
                    .ok_or(ResolutionError::CountOverflow)
            })?;
            index.charge(operations)?;
        }
        let selection = decoded.and_then(|proof| {
            let native = index.imports.get(&source.span()).copied().flatten()?;
            let import = rootlight_ir::decode_typescript_module_import_envelope(native).ok()?;
            if native.evidence.source.as_ref() != Some(source)
                || proof.literal != import.literal
                || proof.module != import.module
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
                    != capture.parents
                || !valid_profiles(&proof, files, capture)
            {
                return None;
            }
            let target_file = files.get(&proof.target.span().file()).copied()?;
            if !whole_source(&proof.target, target_file) {
                return None;
            }
            let target = modules.get(&target_file.id).copied().flatten()?;
            Some(Selection {
                target,
                file: target_file,
                evidence: Evidence { envelope },
            })
        });
        index
            .compiler
            .entry(source.span())
            .and_modify(|entry| *entry = None)
            .or_insert(selection);
    }
    Ok(())
}

pub(super) fn capture(
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
    extensions: &[ExtensionEnvelope],
    preparation: &super::ExtensionPreparation,
    cancellation: &Cancellation,
) -> Result<Option<Capture>, ResolutionError> {
    let Some(producer) = capture_producer(provenance) else {
        return Ok(None);
    };
    let mut inputs = BTreeSet::new();
    for source in &producer.input_sources {
        cancellation.check()?;
        let Some(file) = files.get(&source.span().file()).copied() else {
            return Ok(None);
        };
        if !whole_source(source, file) || !inputs.insert(file.id) {
            return Ok(None);
        }
    }
    if inputs.len() != files.len() {
        return Ok(None);
    }
    let mut parents = BTreeSet::from([FactRef::Fact(producer.id)]);
    let chunks = preparation.records(
        &preparation.chunks,
        extensions,
        rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE,
    )?;
    let mut witnesses = Vec::new();
    for witness in &preparation.chunks {
        cancellation.check()?;
        let envelope = preparation.get(
            *witness,
            extensions,
            rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE,
        )?;
        let Ok(chunk) = rootlight_ir::decode_typescript_program_capture_envelope(envelope) else {
            return Ok(None);
        };
        if envelope.provenance != producer.id
            || envelope.repository != producer.repository
            || envelope.generation != producer.generation
            || chunk.provider != producer.build_context.digest()
            || !parents.insert(FactRef::Fact(envelope.id))
        {
            return Ok(None);
        }
        witnesses.push((
            *witness,
            rootlight_ids::content_hash(envelope.payload.as_bytes()),
        ));
    }
    let provider = producer.build_context.digest();
    let Ok(request) = rootlight_ir::decode_typescript_program_capture_packet_from_iter(
        chunks.iter().copied(),
        TypeScriptProgramCaptureKind::Request,
        provider,
    ) else {
        cancellation.check()?;
        return Ok(None);
    };
    cancellation.check()?;
    let Ok(response) = rootlight_ir::decode_typescript_program_capture_packet_from_iter(
        chunks.iter().copied(),
        TypeScriptProgramCaptureKind::Response,
        provider,
    ) else {
        cancellation.check()?;
        return Ok(None);
    };
    cancellation.check()?;
    Ok(Some(Capture {
        provenance: producer.clone(),
        parents,
        inputs,
        files: files
            .iter()
            .map(|(id, file)| (*id, (**file).clone()))
            .collect(),
        chunks: witnesses,
        request,
        response,
        json: std::cell::OnceCell::new(),
    }))
}

fn capture_producer<'a>(
    provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
) -> Option<&'a ProvenanceRecord> {
    let mut producers = provenance.values().copied().filter(|record| {
        record.producer.name() == CAPTURE_NAME || record.rule.as_deref() == Some(CAPTURE_RULE)
    });
    let producer = producers.next()?;
    (producers.next().is_none()
        && producer.producer.name() == CAPTURE_NAME
        && producer.rule.as_deref() == Some(CAPTURE_RULE)
        && producer.producer_kind == ProducerKind::Compiler
        && producer.language == "typescript"
        && producer.frontend_version.as_deref() == Some("4.9.5")
        && producer.producer.configuration_hash() == producer.build_context.digest())
    .then_some(producer)
}

impl Capture {
    pub(super) fn check_frame(
        &self,
        files: &BTreeMap<FileId, &FileRecord>,
        provenance: &BTreeMap<FactId, &ProvenanceRecord>,
        extensions: &[ExtensionEnvelope],
        preparation: &super::ExtensionPreparation,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        if capture_producer(provenance) != Some(&self.provenance) || files.len() != self.files.len()
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        for (id, expected) in &self.files {
            cancellation.check()?;
            if files.get(id).copied() != Some(expected) {
                return Err(ResolutionError::UnsupportedIdentityRemap);
            }
        }
        for (witness, hash) in &self.chunks {
            cancellation.check()?;
            let envelope = preparation.get(
                *witness,
                extensions,
                rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE,
            )?;
            if envelope.repository != self.provenance.repository
                || envelope.generation != self.provenance.generation
                || envelope.provenance != self.provenance.id
                || envelope.version != "1"
                || envelope.criticality != rootlight_ir::ExtensionCriticality::Noncritical
                || envelope.evidence.source.is_some()
                || envelope.evidence.derivation != [FactRef::Fact(self.provenance.id)]
                || rootlight_ids::content_hash(envelope.payload.as_bytes()) != *hash
            {
                return Err(ResolutionError::UnsupportedIdentityRemap);
            }
        }
        Ok(())
    }
}

fn whole_source(source: &SourceRef, file: &FileRecord) -> bool {
    source.repository() == file.repository
        && source.generation() == file.generation
        && source.span().file() == file.id
        && source.content_hash() == file.content_hash
        && source.span().start_byte() == 0
        && source.span().end_byte() == file.byte_length
}

fn project_path(path: &str) -> Option<&str> {
    if path == PROJECT {
        Some("")
    } else {
        path.strip_prefix("/__rootlight_project__/")
    }
}

fn directory(path: &str, files: &BTreeMap<FileId, &FileRecord>) -> bool {
    let Some(relative) = project_path(path) else {
        return path == TOOL || path == "/__rootlight_tool__/lib";
    };
    relative.is_empty()
        || files.values().any(|file| {
            file.path
                .strip_prefix(relative)
                .is_some_and(|tail| tail.starts_with('/'))
        })
}

fn valid_profiles(
    proof: &TypeScriptCompilerModule,
    files: &BTreeMap<FileId, &FileRecord>,
    capture: &Capture,
) -> bool {
    if proof.profiles.is_empty() || !capture.inputs.contains(&proof.target.span().file()) {
        return false;
    }
    proof.profiles.iter().all(|profile| {
        !profile.configuration_sources.is_empty()
            && profile.configuration_sources.iter().all(|source| {
                files
                    .get(&source.span().file())
                    .is_some_and(|file| whole_source(source, file) && file.path.ends_with(".json"))
                    && profile.lookups.iter().any(|lookup| {
                        lookup.operation == "read_file"
                            && lookup.source.as_ref() == Some(source)
                            && lookup.outcome == TypeScriptCompilerModuleLookupOutcome::Present
                    })
            })
            && profile
                .lookups
                .iter()
                .all(|lookup| valid_lookup(lookup, files, capture))
            && profile.lookups.iter().any(|lookup| {
                lookup.outcome == TypeScriptCompilerModuleLookupOutcome::Present
                    && lookup.source.as_ref() == Some(&proof.target)
                    && matches!(
                        lookup.operation.as_str(),
                        "read_file" | "file_exists" | "realpath"
                    )
            })
    })
}

fn valid_lookup(
    lookup: &TypeScriptCompilerModuleLookup,
    files: &BTreeMap<FileId, &FileRecord>,
    capture: &Capture,
) -> bool {
    let file_operation = matches!(lookup.operation.as_str(), "read_file" | "file_exists");
    let directory_operation = matches!(
        lookup.operation.as_str(),
        "directory_exists" | "get_directories" | "read_directory"
    );
    if !(file_operation || directory_operation || lookup.operation == "realpath") {
        return false;
    }
    match lookup.outcome {
        TypeScriptCompilerModuleLookupOutcome::Present => {
            if let Some(source) = &lookup.source {
                let Some(file) = files.get(&source.span().file()).copied() else {
                    return false;
                };
                !directory_operation
                    && whole_source(source, file)
                    && capture.inputs.contains(&file.id)
                    && project_path(&lookup.path) == Some(file.path.as_str())
                    && lookup.content_hash == Some(file.content_hash)
            } else if lookup.content_hash.is_some() {
                !directory_operation && lookup.path.starts_with("/__rootlight_tool__/lib/")
            } else {
                (directory_operation || lookup.operation == "realpath")
                    && directory(&lookup.path, files)
            }
        }
        TypeScriptCompilerModuleLookupOutcome::KnownAbsent => {
            if lookup.source.is_some() || lookup.content_hash.is_some() {
                return false;
            }
            let Some(relative) = project_path(&lookup.path) else {
                return lookup.path.starts_with("/__rootlight_tool__/lib/");
            };
            if relative.split('/').any(|part| part == "node_modules") {
                return false;
            }
            if directory_operation {
                !directory(&lookup.path, files)
            } else if file_operation {
                !files.values().any(|file| file.path == relative)
            } else {
                !directory(&lookup.path, files) && !files.values().any(|file| file.path == relative)
            }
        }
    }
}
