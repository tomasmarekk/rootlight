//! Joins selected compiler JSX names to retained markup and declaration witnesses.
//! Non-emitted JSX supplies checker source bindings without runtime call claims.

use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptCapturedProgram, TypeScriptProgramJsxBinding, TypeScriptProgramJsxKind,
    TypeScriptProgramLookupOperation, TypeScriptProgramLookupOutcome, TypeScriptProgramRequest,
    TypeScriptProgramResult,
};
use rootlight_ir::{
    ExtensionEnvelope, FactDomain, FactRef, FileRecord, IrDocumentUsage, IrDocumentUsageError,
    OccurrenceTarget, TypeScriptCompilerJsx, TypeScriptCompilerJsxKind,
    TypeScriptCompilerJsxProfile, new_typescript_compiler_jsx_envelope,
    typescript_compiler_module_inventory,
};

const PROJECT: &str = "/__rootlight_project__/";
const MAX_PROOFS: usize = 4096;

#[expect(
    clippy::too_many_arguments,
    reason = "projection preserves independent source, compiler, quota and memory owners"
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
    if !result.programs.iter().any(|program| {
        program
            .jsx_bindings
            .as_ref()
            .is_some_and(|rows| !rows.is_empty())
    }) {
        return Ok(Vec::new());
    }
    let mut usage = IrDocumentUsage::measure(document, limits)
        .and_then(|usage| {
            IrDocumentUsage::measure(plan, limits)
                .and_then(|additional| usage.checked_add(additional, limits))
        })
        .map_err(|_| FirstSliceError::Limits)?;
    let compiler = plan.provenance.first().ok_or(FirstSliceError::Identity)?;
    let inventory =
        typescript_compiler_module_inventory(&document.files, || cancellation.check().is_ok())
            .map_err(|_| {
                check_cancellation(cancellation)
                    .err()
                    .unwrap_or(FirstSliceError::Identity)
            })?;
    let files = document
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    let snapshots = sources
        .iter()
        .map(|source| (source.snapshot.file(), &source.snapshot))
        .collect::<BTreeMap<_, _>>();
    let mut parents = plan
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
        .map(|envelope| FactRef::Fact(envelope.id))
        .collect::<Vec<_>>();
    parents.push(FactRef::Fact(compiler.id));
    parents.sort_unstable();
    parents.dedup();
    let mut native = BTreeMap::new();
    for element in document.entities.iter().filter(|element| {
        element.language == "typescript" && element.kind == EntityKind::MarkupElement
    }) {
        check_cancellation(cancellation)?;
        if let Some(source) = element.evidence.source.as_ref() {
            native
                .entry(source.span())
                .and_modify(|value| *value = None)
                .or_insert(Some(element));
        }
    }
    let mut output = Vec::new();
    for element in native.values().flatten().copied() {
        check_cancellation(cancellation)?;
        if output.len() >= MAX_PROOFS {
            break;
        }
        let Some(full) = element.evidence.source.as_ref() else {
            continue;
        };
        if !document.skipped_regions.iter().any(|gap| {
            gap.domain == FactDomain::Relations
                && gap.source == *full
                && gap.detail == "jsx-runtime-and-component-binding-unavailable"
        }) {
            continue;
        }
        let Some(snapshot) = snapshots.get(&full.span().file()).copied() else {
            continue;
        };
        if snapshot.content_hash() != full.content_hash() {
            return Err(FirstSliceError::Identity);
        }
        let path = format!("{PROJECT}{}", snapshot.path().as_str());
        let mut selected = None;
        let mut profiles = Vec::new();
        let mut complete = true;
        for program in result.programs.iter().filter(|program| {
            program
                .source_files
                .iter()
                .any(|member| member.path == path)
        }) {
            let Some(profile) = profile(document, request, result, program, &files, cancellation)?
            else {
                complete = false;
                break;
            };
            let Some(observations) = program.jsx_bindings.as_ref() else {
                complete = false;
                break;
            };
            let mut matching = None;
            for observation in observations.iter().filter(|row| row.source == path) {
                if super::projection::span(
                    snapshot,
                    observation.element.start,
                    observation.element.end,
                    cancellation,
                )? != Some(full.span())
                {
                    continue;
                }
                let candidate = candidate(
                    document,
                    element,
                    full,
                    snapshot,
                    observation,
                    &files,
                    &snapshots,
                    cancellation,
                )?;
                if matching.is_some() || candidate.is_none() {
                    complete = false;
                    break;
                }
                matching = candidate;
            }
            let Some(candidate) = matching else {
                complete = false;
                break;
            };
            if selected
                .as_ref()
                .is_some_and(|previous| previous != &candidate)
            {
                complete = false;
                break;
            }
            selected = Some(candidate);
            profiles.push(profile);
        }
        let Some(mut proof) = selected.filter(|_| complete && !profiles.is_empty()) else {
            continue;
        };
        proof.inventory = inventory;
        proof.context = compiler.build_context.digest();
        proof.bundle = compiler.binary_digest;
        proof.profiles = profiles;
        let envelope = new_typescript_compiler_jsx_envelope(
            document.repository,
            document.generation,
            compiler.id,
            full.clone(),
            &proof,
            &parents,
        )
        .map_err(|_| FirstSliceError::Identity)?;
        let next = IrDocumentUsage::measure_extension(&envelope, limits)
            .and_then(|additional| usage.clone().checked_add(additional, limits));
        let next = match next {
            Ok(next) => next,
            Err(IrDocumentUsageError::Validation(_)) => break,
            Err(_) => return Err(FirstSliceError::Limits),
        };
        admission(super::projection::retained_memory_bytes(&envelope)?)?;
        output
            .try_reserve_exact(1)
            .map_err(|_| FirstSliceError::Limits)?;
        output.push(envelope);
        usage = next;
    }
    Ok(output)
}

#[expect(
    clippy::too_many_arguments,
    reason = "native markup and target declarations have separate physical sources"
)]
fn candidate(
    document: &NormalizedIrDocument,
    element: &EntityRecord,
    full: &SourceRef,
    snapshot: &SourceSnapshot,
    observed: &TypeScriptProgramJsxBinding,
    files: &BTreeMap<&str, &FileRecord>,
    snapshots: &BTreeMap<rootlight_ids::FileId, &SourceSnapshot>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerJsx>, FirstSliceError> {
    let Some(tag) = super::keys::reference(document, snapshot, observed.tag, cancellation)? else {
        return Ok(None);
    };
    if !super::keys::contains(full.span(), tag.span())
        || full.span() == tag.span()
        || element.canonical_name != observed.name
        || !super::keys::definition(document, element.id, tag.span())
        || !document.occurrences.iter().any(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntax_kind == "typescript.jsx_name.definition"
                && site.source == tag
                && site.target == OccurrenceTarget::Resolved { symbol: element.id }
        })
    {
        return Ok(None);
    }
    let Some(target_file) = observed
        .target
        .path
        .strip_prefix(PROJECT)
        .and_then(|path| files.get(path))
        .copied()
    else {
        return Ok(None);
    };
    if target_file.language != "typescript" {
        return Ok(None);
    }
    let Some(target_snapshot) = snapshots.get(&target_file.id).copied() else {
        return Ok(None);
    };
    let Some(declaration) = super::keys::reference(
        document,
        target_snapshot,
        observed.target.declaration,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let Some(declaration_name) = super::keys::reference(
        document,
        target_snapshot,
        observed.target.name,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let (kind, target_kind) = match observed.kind {
        TypeScriptProgramJsxKind::Component => {
            (TypeScriptCompilerJsxKind::Component, EntityKind::Variable)
        }
        TypeScriptProgramJsxKind::Intrinsic => {
            (TypeScriptCompilerJsxKind::Intrinsic, EntityKind::Field)
        }
    };
    let mut targets = document.entities.iter().filter(|target| {
        target.language == "typescript"
            && target.kind == target_kind
            && target.canonical_name == observed.name
            && !target.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
            && target.evidence.source.as_ref().is_some_and(|source| {
                source.content_hash() == declaration.content_hash()
                    && super::keys::contains(declaration.span(), source.span())
            })
            && super::keys::definition(document, target.id, declaration_name.span())
    });
    let Some(target) = targets.next() else {
        return Ok(None);
    };
    if targets.next().is_some() || element.id == target.id {
        return Ok(None);
    }
    Ok(Some(TypeScriptCompilerJsx {
        element: element.id,
        tag: tag.span(),
        name: observed.name.clone(),
        kind,
        target: target.id,
        declaration,
        declaration_name,
        inventory: ContentHash::from_bytes([0; 32]),
        context: ContentHash::from_bytes([0; 32]),
        bundle: ContentHash::from_bytes([0; 32]),
        profiles: Vec::new(),
    }))
}

fn profile(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
    program: &TypeScriptCapturedProgram,
    files: &BTreeMap<&str, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerJsxProfile>, FirstSliceError> {
    check_cancellation(cancellation)?;
    if program
        .effective_options
        .get("jsx")
        .is_some_and(|value| value.as_u64() != Some(1))
        || program
            .effective_options
            .get("noEmit")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        || !request.profiles.iter().any(|selected| {
            selected.id == program.id && selected.config_path == program.config_path
        })
        || program
            .configuration_diagnostics
            .as_ref()
            .is_none_or(|diagnostics| {
                diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.category == "error")
            })
    {
        return Ok(None);
    }
    let Some(end) = program.configuration_lookup_end else {
        return Ok(None);
    };
    let Some(configuration) = result.lookups.get(program.lookup_start..end) else {
        return Ok(None);
    };
    let mut configuration_sources = Vec::new();
    for lookup in configuration {
        check_cancellation(cancellation)?;
        if lookup.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Ok(None);
        }
        if lookup.operation != TypeScriptProgramLookupOperation::ReadFile
            || lookup.outcome != TypeScriptProgramLookupOutcome::Present
        {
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
    let options =
        serde_json::to_vec(&program.effective_options).map_err(|_| FirstSliceError::Identity)?;
    Ok(Some(TypeScriptCompilerJsxProfile {
        id: program.id.clone(),
        configuration_sources,
        effective_options: content_hash(&options),
    }))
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
