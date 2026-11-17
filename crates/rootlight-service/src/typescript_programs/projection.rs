//! Projects selected compiler imports onto current native physical statements.
//! Complete local lookup witnesses can resolve a module without claiming runtime
//! loading, imported-name binding, or completeness of unrelated build profiles.

use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptCapturedProgram, TypeScriptProgramLookup,
    TypeScriptProgramLookupOperation as Operation, TypeScriptProgramLookupOutcome as Outcome,
    TypeScriptProgramOrigin, TypeScriptProgramResult,
};
use rootlight_ir::{
    ExtensionEnvelope, FactRef, FileRecord, IrDocumentUsage, IrDocumentUsageError,
    TypeScriptCompilerModule, TypeScriptCompilerModuleLookup,
    TypeScriptCompilerModuleLookupOutcome, TypeScriptCompilerModuleProfile,
    decode_typescript_module_import_envelope, new_typescript_compiler_module_envelope,
    typescript_compiler_module_inventory,
};

const PROJECT: &str = "/__rootlight_project__/";
const TOOL: &str = "/__rootlight_tool__/";
const MAX_PROOFS: usize = 4096;

#[expect(
    clippy::too_many_arguments,
    reason = "projection retains the caller's independent quota and memory authorities"
)]
pub(super) fn project(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
    sources: &[RustSourceInput],
    plan: &NormalizedIrDocument,
    limits: &IrLimits,
    cancellation: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<Vec<ExtensionEnvelope>, FirstSliceError> {
    let mut usage =
        IrDocumentUsage::measure_with_checkpoint(document, limits, || cancellation.check().is_ok())
            .and_then(|usage| {
                IrDocumentUsage::measure_with_checkpoint(plan, limits, || {
                    cancellation.check().is_ok()
                })
                .and_then(|additional| usage.checked_add(additional, limits))
            })
            .map_err(|_| {
                check_cancellation(cancellation)
                    .err()
                    .unwrap_or(FirstSliceError::Limits)
            })?;
    let inventory =
        typescript_compiler_module_inventory(&document.files, || cancellation.check().is_ok())
            .map_err(|_| {
                check_cancellation(cancellation)
                    .err()
                    .unwrap_or(FirstSliceError::Identity)
            })?;
    let compiler = plan.provenance.first().ok_or(FirstSliceError::Identity)?;
    let context = compiler.build_context.digest();
    let files = document
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    let snapshots = sources
        .iter()
        .map(|source| (source.snapshot.file(), &source.snapshot))
        .collect::<BTreeMap<_, _>>();
    let mut provenance = BTreeMap::new();
    for record in &document.provenance {
        check_cancellation(cancellation)?;
        if provenance.insert(record.id, record).is_some() {
            return Err(FirstSliceError::Identity);
        }
    }
    let mut parents = plan
        .extensions
        .iter()
        .map(|envelope| FactRef::Fact(envelope.id))
        .collect::<Vec<_>>();
    parents.push(FactRef::Fact(compiler.id));
    parents.sort_unstable();
    parents.dedup();
    let mut output = Vec::new();
    for native in document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
    {
        check_cancellation(cancellation)?;
        if output.len() >= MAX_PROOFS {
            break;
        }
        let Some(source) = native.evidence.source.as_ref() else {
            continue;
        };
        let Ok(import) = decode_typescript_module_import_envelope(native) else {
            continue;
        };
        let Some(snapshot) = snapshots.get(&source.span().file()).copied() else {
            continue;
        };
        let Some(file) = files.get(snapshot.path().as_str()).copied() else {
            continue;
        };
        if source.repository() != document.repository
            || source.generation() != document.generation
            || !native_import_source_is_current(native, file, snapshot, &provenance)
        {
            return Err(FirstSliceError::Identity);
        }
        let path = format!("{PROJECT}{}", file.path);
        let mut profiles = Vec::new();
        let mut target = None;
        let mut complete = true;
        for program in result.programs.iter().filter(|program| {
            program
                .source_files
                .iter()
                .any(|member| member.path == path)
        }) {
            let Some((selected, witness)) = profile(
                document,
                request,
                result,
                program,
                &files,
                snapshot,
                source,
                &import,
                cancellation,
            )?
            else {
                complete = false;
                break;
            };
            if target
                .as_ref()
                .is_some_and(|previous| previous != &selected)
            {
                complete = false;
                break;
            }
            target = Some(selected);
            profiles.push(witness);
        }
        if !complete || profiles.is_empty() {
            continue;
        }
        let Some(target) = target else {
            continue;
        };
        profiles.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        let proof = TypeScriptCompilerModule {
            literal: import.literal,
            module: import.module,
            target,
            inventory,
            context,
            bundle: compiler.binary_digest,
            profiles,
        };
        let envelope = new_typescript_compiler_module_envelope(
            document.repository,
            document.generation,
            compiler.id,
            source.clone(),
            &proof,
            &parents,
        )
        .map_err(|_| FirstSliceError::Identity)?;
        let next_usage = IrDocumentUsage::measure_extension(&envelope, limits)
            .and_then(|additional| usage.clone().checked_add(additional, limits));
        let next_usage = match next_usage {
            Ok(usage) => usage,
            Err(IrDocumentUsageError::Validation(_)) => break,
            Err(_) => return Err(FirstSliceError::Limits),
        };
        // Compiler packet size and retained IR have different owners and quotas.
        // Admit each additional proof against the generation's actual capacity.
        admission(retained_memory_bytes(&envelope)?)?;
        output
            .try_reserve_exact(1)
            .map_err(|_| FirstSliceError::Limits)?;
        output.push(envelope);
        usage = next_usage;
    }
    Ok(output)
}

fn native_import_source_is_current(
    native: &ExtensionEnvelope,
    file: &FileRecord,
    snapshot: &SourceSnapshot,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
) -> bool {
    let Some(source) = native.evidence.source.as_ref() else {
        return false;
    };
    let Some(full) = file.evidence.source.as_ref() else {
        return false;
    };
    let Some(parser) = provenance.get(&native.provenance).copied() else {
        return false;
    };
    // Deep composition selects a project-owned file but retains parser-owned
    // syntax. Authenticate that original parser against the full current input.
    native.repository == file.repository
        && native.generation == file.generation
        && source.repository() == file.repository
        && source.generation() == file.generation
        && source.content_hash() == file.content_hash
        && source.span().file() == file.id
        && source.span().end_byte() <= file.byte_length
        && snapshot.file() == file.id
        && snapshot.path().as_str() == file.path
        && snapshot.content_hash() == file.content_hash
        && u64::try_from(snapshot.content().len()).ok() == Some(file.byte_length)
        && file.language == "typescript"
        && full.repository() == file.repository
        && full.generation() == file.generation
        && full.content_hash() == file.content_hash
        && full.span().file() == file.id
        && full.span().start_byte() == 0
        && full.span().end_byte() == file.byte_length
        && parser.repository == file.repository
        && parser.generation == file.generation
        && parser.producer_kind == ProducerKind::Parser
        && parser.tier == AnalysisTier::TierD
        && parser.language == "typescript"
        && parser.input_sources.as_slice() == std::slice::from_ref(full)
        && parser.evidence_sources.as_slice() == std::slice::from_ref(full)
        && derive_provenance_record_id(parser).is_ok_and(|id| id == parser.id)
}

pub(super) fn retained_memory_bytes(envelope: &ExtensionEnvelope) -> Result<u64, FirstSliceError> {
    let bytes = envelope
        .evidence
        .derivation
        .capacity()
        .checked_mul(std::mem::size_of::<FactRef>())
        .and_then(|bytes| bytes.checked_add(std::mem::size_of::<ExtensionEnvelope>()))
        .and_then(|bytes| bytes.checked_add(envelope.namespace.capacity()))
        .and_then(|bytes| bytes.checked_add(envelope.version.capacity()))
        .and_then(|bytes| bytes.checked_add(envelope.payload.capacity()))
        .ok_or(FirstSliceError::Limits)?;
    u64::try_from(bytes).map_err(|_| FirstSliceError::Limits)
}

#[expect(
    clippy::too_many_arguments,
    reason = "projection joins independent captured source authorities"
)]
fn profile(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
    program: &TypeScriptCapturedProgram,
    files: &BTreeMap<&str, &FileRecord>,
    snapshot: &SourceSnapshot,
    source: &SourceRef,
    native: &rootlight_ir::TypeScriptModuleImport,
    cancellation: &Cancellation,
) -> Result<Option<(SourceRef, TypeScriptCompilerModuleProfile)>, FirstSliceError> {
    let Some(configuration_end) = program.configuration_lookup_end else {
        return Ok(None);
    };
    let Some(diagnostics) = program.configuration_diagnostics.as_ref() else {
        return Ok(None);
    };
    if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.category == "error")
    {
        return Ok(None);
    }
    let Some(configuration) = result.lookups.get(program.lookup_start..configuration_end) else {
        return Ok(None);
    };
    if configuration
        .iter()
        .any(|lookup| lookup.outcome == Outcome::NotAdmitted)
    {
        return Ok(None);
    }
    let path = format!("{PROJECT}{}", snapshot.path().as_str());
    let mut matching = None;
    for import in program
        .imports
        .iter()
        .filter(|import| import.importer == path && import.literal == native.module)
    {
        check_cancellation(cancellation)?;
        if span(
            snapshot,
            import.statement_start,
            import.statement_end,
            cancellation,
        )? != Some(source.span())
            || span(
                snapshot,
                import.literal_start,
                import.literal_end,
                cancellation,
            )? != Some(native.literal)
        {
            continue;
        }
        if matching.replace(import).is_some() {
            return Ok(None);
        }
    }
    let Some(import) = matching else {
        return Ok(None);
    };
    if import.compiler_import != Some(true) || import.lookup_start == import.lookup_end {
        return Ok(None);
    }
    let Some(target_path) = import.target.as_deref() else {
        return Ok(None);
    };
    // Module augmentation adds declaration files without changing the physical
    // module target. Its complete inputs remain bound by the retained packets
    // and inventory; this proof does not establish imported-name identity.
    let target_symbol = import
        .symbol_declaration_files
        .iter()
        .any(|path| path == target_path);
    let side_effect_script =
        import.side_effect_only == Some(true) && import.symbol_declaration_files.is_empty();
    if !target_symbol && !side_effect_script {
        return Ok(None);
    }
    let Some(target) = target_path
        .strip_prefix(PROJECT)
        .and_then(|path| files.get(path))
        .copied()
    else {
        return Ok(None);
    };
    if target.language != "typescript" {
        return Ok(None);
    }
    if !program.source_files.iter().any(|member| {
        member.path == target_path
            && member.origin == TypeScriptProgramOrigin::Project
            && member.file_id.as_deref() == Some(target.id.to_string().as_str())
            && member.content_hash == target.content_hash.to_string()
    }) {
        return Ok(None);
    }
    let Some(trace) = result.lookups.get(import.lookup_start..import.lookup_end) else {
        return Ok(None);
    };
    if trace
        .iter()
        .any(|lookup| lookup.outcome == Outcome::NotAdmitted)
    {
        return Ok(None);
    }
    let target_source = whole(document, target)?;
    let Some(lookups) = lookups(document, files, configuration, trace)? else {
        return Ok(None);
    };
    if !lookups.iter().any(|lookup| {
        lookup.path == target_path
            && lookup.outcome == TypeScriptCompilerModuleLookupOutcome::Present
            && lookup.source.as_ref() == Some(&target_source)
    }) {
        return Ok(None);
    }
    let mut configuration_sources = Vec::new();
    for lookup in configuration {
        if lookup.operation != Operation::ReadFile || lookup.outcome != Outcome::Present {
            continue;
        }
        let Some(file) = lookup
            .path
            .strip_prefix(PROJECT)
            .and_then(|path| files.get(path))
            .copied()
        else {
            return Ok(None);
        };
        configuration_sources.push(whole(document, file)?);
    }
    let Some(config) = files.get(program.config_path.as_str()).copied() else {
        return Ok(None);
    };
    if !configuration_sources.contains(&whole(document, config)?) {
        return Ok(None);
    }
    configuration_sources.sort_unstable();
    configuration_sources.dedup();
    let Some(selected) = request
        .profiles
        .iter()
        .find(|profile| profile.id == program.id)
    else {
        return Ok(None);
    };
    if selected.config_path != program.config_path {
        return Ok(None);
    }
    let options =
        serde_json::to_vec(&program.effective_options).map_err(|_| FirstSliceError::Identity)?;
    Ok(Some((
        target_source,
        TypeScriptCompilerModuleProfile {
            id: program.id.clone(),
            configuration_sources,
            effective_options: content_hash(&options),
            lookups,
        },
    )))
}

fn lookups(
    document: &NormalizedIrDocument,
    files: &BTreeMap<&str, &FileRecord>,
    configuration: &[TypeScriptProgramLookup],
    trace: &[TypeScriptProgramLookup],
) -> Result<Option<Vec<TypeScriptCompilerModuleLookup>>, FirstSliceError> {
    let relevant_config = configuration.iter().filter(|lookup| {
        matches!(
            lookup.operation,
            Operation::ReadFile | Operation::FileExists | Operation::Realpath
        )
    });
    let Some(count) = relevant_config
        .clone()
        .count()
        .checked_add(trace.len())
        .filter(|count| *count <= 512)
    else {
        return Ok(None);
    };
    let mut output = Vec::new();
    output
        .try_reserve_exact(count)
        .map_err(|_| FirstSliceError::Limits)?;
    // Directory enumeration is already retained in the packet parents and bound
    // by the complete file inventory. Repeating it for every import would copy
    // the same selected-program census hundreds of times.
    for lookup in relevant_config.chain(trace) {
        let outcome = match lookup.outcome {
            Outcome::Present => TypeScriptCompilerModuleLookupOutcome::Present,
            Outcome::KnownAbsent => TypeScriptCompilerModuleLookupOutcome::KnownAbsent,
            Outcome::NotAdmitted => return Ok(None),
        };
        let file_operation = matches!(
            lookup.operation,
            Operation::ReadFile | Operation::FileExists
        ) || (lookup.operation == Operation::Realpath
            && lookup.content_hash.is_some());
        let source = if lookup.outcome == Outcome::Present && file_operation {
            if let Some(path) = lookup.path.strip_prefix(PROJECT) {
                let Some(file) = files.get(path).copied() else {
                    return Ok(None);
                };
                Some(whole(document, file)?)
            } else if lookup.path.starts_with(TOOL) {
                None
            } else {
                return Ok(None);
            }
        } else {
            None
        };
        let hash = lookup
            .content_hash
            .as_ref()
            .map(|hash| hash.parse::<ContentHash>())
            .transpose()
            .map_err(|_| FirstSliceError::Identity)?;
        if source
            .as_ref()
            .is_some_and(|source| Some(source.content_hash()) != hash)
        {
            return Ok(None);
        }
        let operation = match lookup.operation {
            Operation::ReadFile => "read_file",
            Operation::FileExists => "file_exists",
            Operation::DirectoryExists => "directory_exists",
            Operation::GetDirectories => "get_directories",
            Operation::ReadDirectory => "read_directory",
            Operation::Realpath => "realpath",
        };
        output.push(TypeScriptCompilerModuleLookup {
            path: lookup.path.clone(),
            operation: operation.to_owned(),
            outcome,
            source,
            content_hash: hash,
        });
    }
    Ok(Some(output))
}

fn whole(document: &NormalizedIrDocument, file: &FileRecord) -> Result<SourceRef, FirstSliceError> {
    Ok(SourceRef::new(
        document.repository,
        document.generation,
        SourceSpan::new(file.id, 0, file.byte_length).map_err(|_| FirstSliceError::Identity)?,
        file.content_hash,
        None,
    ))
}

pub(super) fn span(
    snapshot: &SourceSnapshot,
    start: usize,
    end: usize,
    cancellation: &Cancellation,
) -> Result<Option<SourceSpan>, FirstSliceError> {
    let Some(view) = rootlight_vfs::SourceText::parse(snapshot.content(), cancellation)
        .map_err(|error| FirstSliceError::Cancelled(error.reason()))?
    else {
        return Ok(None);
    };
    let mut decoded = 0_usize;
    let mut physical = if view.encoding() == rootlight_vfs::TextEncoding::Utf8 {
        0_usize
    } else {
        2_usize
    };
    let mut first = None;
    let mut last = None;
    for (index, character) in view.chars().enumerate() {
        if index % 1024 == 0 {
            check_cancellation(cancellation)?;
        }
        if decoded == start {
            first = Some(physical);
        }
        if decoded == end {
            last = Some(physical);
            break;
        }
        decoded += character.len_utf8();
        physical += view.encoding().character_bytes(character);
    }
    if decoded == start {
        first = Some(physical);
    }
    if decoded == end {
        last = Some(physical);
    }
    let (Some(start), Some(end)) = (first, last) else {
        return Ok(None);
    };
    Ok(Some(
        SourceSpan::new(
            snapshot.file(),
            u64::try_from(start).map_err(|_| FirstSliceError::Limits)?,
            u64::try_from(end).map_err(|_| FirstSliceError::Limits)?,
        )
        .map_err(|_| FirstSliceError::Identity)?,
    ))
}
