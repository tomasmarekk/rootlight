//! Joins selected compiler alias observations to existing native computed Fields.
//! Physical module selection remains distinct from the imported key's identity.

use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptProgramImportedKey, TypeScriptProgramRange, TypeScriptProgramResult,
};
use rootlight_ir::{
    EntityFlag, ExtensionEnvelope, IrDocumentUsage, IrDocumentUsageError, OccurrenceTarget,
    TypeScriptCompilerKey, decode_typescript_compiler_module_envelope,
    new_typescript_compiler_key_envelope,
};

const PROJECT: &str = "/__rootlight_project__/";
const KEY_REFERENCE: &str = "typescript.computed_source_key.reference";
const MAX_KEYS: usize = 4096;

pub(super) fn project(
    document: &NormalizedIrDocument,
    result: &TypeScriptProgramResult,
    sources: &[RustSourceInput],
    plan: &NormalizedIrDocument,
    limits: &IrLimits,
    cancellation: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<Vec<ExtensionEnvelope>, FirstSliceError> {
    let mut usage = IrDocumentUsage::measure(document, limits)
        .and_then(|usage| {
            IrDocumentUsage::measure(plan, limits)
                .and_then(|additional| usage.checked_add(additional, limits))
        })
        .map_err(|_| FirstSliceError::Limits)?;
    let compiler = plan.provenance.first().ok_or(FirstSliceError::Identity)?;
    let snapshots = sources
        .iter()
        .map(|source| (source.snapshot.file(), &source.snapshot))
        .collect::<BTreeMap<_, _>>();
    let files = document
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    let mut output = Vec::new();
    for field in document.entities.iter().filter(|field| {
        field.language == "typescript"
            && field.kind == EntityKind::Field
            && field.flags == [EntityFlag::Synthetic]
            && field.canonical_name == "<computed-property>"
    }) {
        check_cancellation(cancellation)?;
        if output.len() >= MAX_KEYS {
            break;
        }
        let Some(property) = field.evidence.source.as_ref() else {
            continue;
        };
        let Some(snapshot) = snapshots.get(&property.span().file()).copied() else {
            continue;
        };
        if snapshot.content_hash() != property.content_hash() {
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
            let Some(observations) = program.imported_keys.as_ref() else {
                complete = false;
                break;
            };
            let mut matching = None;
            for observation in observations.iter().filter(|key| key.importer == path) {
                if physical(snapshot, observation.property, cancellation)? != Some(property.span())
                {
                    continue;
                }
                let candidate = candidate(
                    document,
                    plan,
                    field,
                    property,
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
            profiles.push(program.id.clone());
        }
        let Some(mut proof) = selected.filter(|_| complete && !profiles.is_empty()) else {
            continue;
        };
        profiles.sort_unstable();
        let Some(module) = plan
            .extensions
            .iter()
            .find(|item| item.id == proof.module_proof)
        else {
            continue;
        };
        let Ok(module_proof) = decode_typescript_compiler_module_envelope(module) else {
            continue;
        };
        if module_proof
            .profiles
            .iter()
            .map(|profile| &profile.id)
            .collect::<Vec<_>>()
            != profiles.iter().collect::<Vec<_>>()
        {
            continue;
        }
        proof.profiles = profiles;
        let envelope = new_typescript_compiler_key_envelope(
            document.repository,
            document.generation,
            compiler.id,
            property.clone(),
            &proof,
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
    reason = "one alias must join independent native and compiler source witnesses"
)]
fn candidate(
    document: &NormalizedIrDocument,
    plan: &NormalizedIrDocument,
    field: &EntityRecord,
    property: &SourceRef,
    snapshot: &SourceSnapshot,
    observed: &TypeScriptProgramImportedKey,
    files: &BTreeMap<&str, &FileRecord>,
    snapshots: &BTreeMap<rootlight_ids::FileId, &SourceSnapshot>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerKey>, FirstSliceError> {
    let Some(bracketed_name) = physical(snapshot, observed.bracketed_name, cancellation)? else {
        return Ok(None);
    };
    let Some(key_use) = physical(snapshot, observed.key_use, cancellation)? else {
        return Ok(None);
    };
    if !definition(document, field.id, bracketed_name) {
        return Ok(None);
    }
    let keys = document
        .occurrences
        .iter()
        .filter(|key| {
            key.role == OccurrenceRole::Reference
                && key.syntax_kind == KEY_REFERENCE
                && key.source.span() == key_use
                && key.source.content_hash() == property.content_hash()
        })
        .collect::<Vec<_>>();
    if keys.len() != 1 {
        return Ok(None);
    }
    let Some(import_statement) =
        reference(document, snapshot, observed.import_statement, cancellation)?
    else {
        return Ok(None);
    };
    let mut modules = plan.extensions.iter().filter(|envelope| {
        envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
            && envelope.evidence.source.as_ref() == Some(&import_statement)
    });
    let Some(module) = modules.next() else {
        return Ok(None);
    };
    if modules.next().is_some() {
        return Ok(None);
    }
    let Ok(module_proof) = decode_typescript_compiler_module_envelope(module) else {
        return Ok(None);
    };
    let Some(target_file) = observed
        .target
        .path
        .strip_prefix(PROJECT)
        .and_then(|path| files.get(path))
        .copied()
    else {
        return Ok(None);
    };
    if module_proof.module != observed.module
        || module_proof.target.span().file() != target_file.id
        || module_proof.target.content_hash() != target_file.content_hash
    {
        return Ok(None);
    }
    let Some(target_snapshot) = snapshots.get(&target_file.id).copied() else {
        return Ok(None);
    };
    let Some(declaration) = reference(
        document,
        target_snapshot,
        observed.target.declaration,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let Some(declaration_name) = reference(
        document,
        target_snapshot,
        observed.target.name,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let mut targets = document.entities.iter().filter(|target| {
        target.language == "typescript"
            && target.kind == EntityKind::Variable
            && target.canonical_name == observed.imported_name
            && target.evidence.source.as_ref().is_some_and(|source| {
                source.content_hash() == declaration.content_hash()
                    && contains(declaration.span(), source.span())
            })
            && definition(document, target.id, declaration_name.span())
    });
    let Some(target) = targets.next() else {
        return Ok(None);
    };
    if targets.next().is_some() {
        return Ok(None);
    }
    let Some(import_specifier) =
        reference(document, snapshot, observed.import_specifier, cancellation)?
    else {
        return Ok(None);
    };
    let Some(import_local_name) =
        reference(document, snapshot, observed.import_local_name, cancellation)?
    else {
        return Ok(None);
    };
    let Some(imported_name_span) = reference(
        document,
        snapshot,
        observed.imported_name_span,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let Some(unique_symbol_annotation) = reference(
        document,
        target_snapshot,
        observed.target.annotation,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(TypeScriptCompilerKey {
        field: field.id,
        target: target.id,
        bracketed_name,
        key_use,
        import_statement,
        import_specifier,
        import_local_name,
        imported_name_span,
        local_name: observed.local_name.clone(),
        imported_name: observed.imported_name.clone(),
        declaration,
        declaration_name,
        unique_symbol_annotation,
        module_proof: module.id,
        profiles: Vec::new(),
    }))
}

pub(super) fn definition(
    document: &NormalizedIrDocument,
    symbol: rootlight_ids::SymbolId,
    span: SourceSpan,
) -> bool {
    let Some(file) = document.files.iter().find(|file| file.id == span.file()) else {
        return false;
    };
    let Some(entity) = document.entities.iter().find(|entity| entity.id == symbol) else {
        return false;
    };
    document
        .occurrences
        .iter()
        .filter(|row| {
            row.role == OccurrenceRole::Definition
                && row.target == OccurrenceTarget::Resolved { symbol }
                && row.source.span() == span
                && row.source.repository() == document.repository
                && row.source.generation() == document.generation
                && row.source.content_hash() == file.content_hash
                && row.evidence.source == entity.evidence.source
        })
        .count()
        == 1
}

pub(super) fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.start_byte() < inner.end_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn physical(
    snapshot: &SourceSnapshot,
    span: TypeScriptProgramRange,
    cancellation: &Cancellation,
) -> Result<Option<SourceSpan>, FirstSliceError> {
    super::projection::span(snapshot, span.start, span.end, cancellation)
}

pub(super) fn reference(
    document: &NormalizedIrDocument,
    snapshot: &SourceSnapshot,
    span: TypeScriptProgramRange,
    cancellation: &Cancellation,
) -> Result<Option<SourceRef>, FirstSliceError> {
    Ok(physical(snapshot, span, cancellation)?.map(|span| {
        SourceRef::new(
            document.repository,
            document.generation,
            span,
            snapshot.content_hash(),
            None,
        )
    }))
}
