//! Joins inferred local Symbol keys to existing Variables and object Fields.
//! Selected-program agreement preserves lexical owners and source identities;
//! exact binding/type evidence does not evaluate a runtime Symbol value.

use super::library_keys::{NativeIndex, library_target, profile};
use super::*;
use rootlight_adapters::typescript_program::{TypeScriptProgramLocalKey, TypeScriptProgramResult};
use rootlight_ir::{
    EntityFlag, ExtensionEnvelope, FactDomain, FactRef, IrDocumentUsage, IrDocumentUsageError,
    OccurrenceRecord, SkippedRegionReason, TypeScriptCompilerLocalKey,
    new_typescript_compiler_local_key_envelope, typescript_compiler_module_inventory,
};

const PROJECT: &str = "/__rootlight_project__/";
const MAX_PROOFS: usize = 4096;
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";

#[expect(
    clippy::too_many_arguments,
    reason = "projection joins native source, compiler inputs and independent resource owners"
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
    native: &NativeIndex<'_>,
) -> Result<Vec<ExtensionEnvelope>, FirstSliceError> {
    if !result.programs.iter().any(|program| {
        program
            .local_keys
            .as_ref()
            .is_some_and(|rows| !rows.is_empty())
    }) {
        return Ok(Vec::new());
    }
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
    let mut gaps = BTreeMap::new();
    for gap in &document.skipped_regions {
        check_cancellation(cancellation)?;
        if gap.domain == FactDomain::Relations && gap.detail == KEY_GAP {
            gaps.entry(gap.source.span())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(gap));
        }
    }
    let mut fields = BTreeMap::new();
    for field in document.entities.iter().filter(|field| {
        field.language == "typescript"
            && field.kind == EntityKind::Field
            && field.flags == [EntityFlag::Synthetic]
            && field.canonical_name == "<computed-property>"
    }) {
        check_cancellation(cancellation)?;
        if let Some(full) = &field.evidence.source {
            fields
                .entry(full.span())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(field));
        }
    }
    let mut parents = plan
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
        .map(|envelope| FactRef::Fact(envelope.id))
        .collect::<Vec<_>>();
    parents.push(FactRef::Fact(compiler.id));
    parents.sort_unstable();
    parents.dedup();
    let mut output = Vec::new();
    for field in fields.values().flatten().copied() {
        check_cancellation(cancellation)?;
        if output.len() >= MAX_PROOFS {
            break;
        }
        let full = field
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let Some(gap) = gaps.get(&full.span()).copied().flatten() else {
            continue;
        };
        let Some(snapshot) = snapshots.get(&full.span().file()).copied() else {
            continue;
        };
        let Some(definition) = native.field(field) else {
            continue;
        };
        if gap.source != *full
            || gap.repository != document.repository
            || gap.generation != document.generation
            || gap.reason != SkippedRegionReason::UnsupportedConstruct
            || gap.provenance != field.provenance
            || gap.evidence.source.as_ref() != Some(full)
            || snapshot.content_hash() != full.content_hash()
        {
            continue;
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
            let Some(rows) = program.local_keys.as_ref() else {
                complete = false;
                break;
            };
            let mut matching = None;
            for row in rows.iter().filter(|row| row.source == path) {
                if super::projection::span(
                    snapshot,
                    row.property.start,
                    row.property.end,
                    cancellation,
                )? != Some(full.span())
                {
                    continue;
                }
                let candidate = candidate(
                    document,
                    request,
                    snapshot,
                    field,
                    definition,
                    row,
                    native,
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
        let envelope = new_typescript_compiler_local_key_envelope(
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
    reason = "local proof joins field, binding, retained compiler source and native authority"
)]
fn candidate(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    snapshot: &SourceSnapshot,
    field: &EntityRecord,
    definition: &OccurrenceRecord,
    row: &TypeScriptProgramLocalKey,
    native: &NativeIndex<'_>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerLocalKey>, FirstSliceError> {
    let mut physical = Vec::new();
    for range in [
        row.bracketed_name,
        row.key_use,
        row.declaration,
        row.declaration_name,
        row.initializer,
        row.callee,
    ] {
        let Some(source) = super::keys::reference(document, snapshot, range, cancellation)? else {
            return Ok(None);
        };
        physical.push(source);
    }
    if physical[0] != definition.source {
        return Ok(None);
    }
    let Some((target, _)) = native.variable(&physical[2], &physical[3], &row.name) else {
        return Ok(None);
    };
    let Some(reference) = native.reference(&physical[1]) else {
        return Ok(None);
    };
    if reference.syntactic_text_hash != content_hash(row.name.as_bytes()) {
        return Ok(None);
    }
    let Some(receiver) = library_target(request, &row.receiver_target)? else {
        return Ok(None);
    };
    Ok(Some(TypeScriptCompilerLocalKey {
        field: field.id,
        target: target.id,
        bracketed_name: physical[0].span(),
        key_use: physical[1].span(),
        name: row.name.clone(),
        declaration: physical[2].clone(),
        declaration_name: physical[3].clone(),
        initializer: physical[4].clone(),
        callee: physical[5].clone(),
        receiver_declaration: receiver[0].clone(),
        receiver_name: receiver[1].clone(),
        receiver_type: receiver[2].clone(),
        inventory: ContentHash::from_bytes([0; 32]),
        context: ContentHash::from_bytes([0; 32]),
        bundle: ContentHash::from_bytes([0; 32]),
        profiles: Vec::new(),
    }))
}
