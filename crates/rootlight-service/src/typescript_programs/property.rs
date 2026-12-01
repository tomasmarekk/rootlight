//! Same-Program observations join existing native References and declarations.

use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptCapturedProgram, TypeScriptProgramLookupOperation, TypeScriptProgramLookupOutcome,
    TypeScriptProgramPropertyBinding, TypeScriptProgramPropertyKind,
    TypeScriptProgramPropertyTarget, TypeScriptProgramRequest, TypeScriptProgramResult,
};
use rootlight_ir::{
    ExtensionEnvelope, FactRef, FileRecord, IrDocumentUsage, IrDocumentUsageError,
    OccurrenceRecord, OccurrenceTarget, TypeScriptCompilerProperty,
    TypeScriptCompilerPropertyDeclaration, TypeScriptCompilerPropertyKind,
    TypeScriptCompilerPropertyProfile, new_typescript_compiler_property_envelope,
    typescript_compiler_module_inventory,
};

const PROJECT: &str = "/__rootlight_project__/";

const MAX_PROOFS: usize = 4096;
const MAX_MEMBER_PROOFS: usize = 8192;
const PARAMETER_PROPERTY_DEFINITION: &str = "typescript.parameter_property_field.definition";
const CLASS_FIELD_DEFINITION: &str = "typescript.property_identifier.definition";
const COMPUTED_FIELD_DEFINITION: &str = "typescript.computed_source_field.definition";
const EXPORT_REFERENCE: &str = "typescript.export_name.reference";

#[derive(Default)]
struct FieldIndex<'a> {
    sites: BTreeMap<(SourceSpan, SourceSpan), Option<FieldSite<'a>>>,
    members: BTreeMap<SourceSpan, Option<FieldSite<'a>>>,
    exported_values: BTreeMap<SourceSpan, Option<FieldSite<'a>>>,
    exports: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
    computed: BTreeMap<(SourceSpan, SourceSpan), Option<FieldSite<'a>>>,
    classes: BTreeMap<rootlight_ids::SymbolId, &'a SourceRef>,
}

#[derive(Clone, Copy)]
struct FieldSite<'a> {
    entity: &'a EntityRecord,
    definition: &'a OccurrenceRecord,
}

#[expect(
    clippy::too_many_arguments,
    reason = "source, compiler, quota and memory owners remain independent"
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
    let observations = result.programs.iter().try_fold(0usize, |total, program| {
        total
            .checked_add(program.property_bindings.as_ref().map_or(0, Vec::len))
            .and_then(|total| {
                total.checked_add(program.member_bindings.as_ref().map_or(0, Vec::len))
            })
            .and_then(|total| {
                program
                    .member_bindings
                    .iter()
                    .flatten()
                    .try_fold(total, |total, member| {
                        total.checked_add(member.alternatives.len())
                    })
            })
            .ok_or(FirstSliceError::Limits)
    })?;
    if observations == 0 {
        return Ok(Vec::new());
    }
    let workspace = document
        .occurrences
        .len()
        .checked_add(document.entities.len())
        .and_then(|n| n.checked_mul(192))
        .and_then(|n| {
            observations
                .checked_mul(1024)
                .and_then(|rows| n.checked_add(rows))
        })
        .and_then(|n| {
            n.checked_add(
                12 * rootlight_adapters::typescript_program::TYPESCRIPT_PROGRAM_MAX_REQUEST_BYTES,
            )
        })
        .ok_or(FirstSliceError::Limits)?;
    admission(u64::try_from(workspace).map_err(|_| FirstSliceError::Limits)?)?;
    let mut usage =
        IrDocumentUsage::measure_with_checkpoint(document, limits, || cancellation.check().is_ok())
            .and_then(|usage| {
                IrDocumentUsage::measure_with_checkpoint(plan, limits, || {
                    cancellation.check().is_ok()
                })
                .and_then(|extra| usage.checked_add(extra, limits))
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
        .map(|f| (f.path.as_str(), f))
        .collect::<BTreeMap<_, _>>();
    let snapshots = sources
        .iter()
        .map(|s| (s.snapshot.file(), &s.snapshot))
        .collect::<BTreeMap<_, _>>();
    let producers = document
        .provenance
        .iter()
        .chain(&plan.provenance)
        .map(|p| (p.id, p))
        .collect::<BTreeMap<_, _>>();
    let mut definitions = BTreeMap::new();
    let mut references = BTreeMap::new();
    let mut fields = FieldIndex::default();
    let include_exports = result.programs.iter().any(|program| {
        program.member_bindings.iter().flatten().any(|row| {
            std::iter::once(&row.target)
                .chain(&row.alternatives)
                .any(|target| target.export_binding.is_some())
        })
    });
    let mut exported = BTreeSet::new();
    for site in document.occurrences.iter().chain(&plan.occurrences) {
        check_cancellation(cancellation)?;
        if site.role == OccurrenceRole::Definition
            && let OccurrenceTarget::Resolved { symbol } = site.target
        {
            definitions
                .entry(symbol)
                .and_modify(|row| *row = None)
                .or_insert(Some(site));
        }
        if include_exports
            && site.role == OccurrenceRole::Reference
            && site.syntax_kind == EXPORT_REFERENCE
            && let OccurrenceTarget::Resolved { symbol } = site.target
            && site.evidence.source.as_ref() == Some(&site.source)
            && producers
                .get(&site.provenance)
                .is_some_and(|p| native_producer(p, document))
        {
            fields
                .exports
                .entry(site.source.span())
                .and_modify(|row| *row = None)
                .or_insert(Some(site));
            exported.insert(symbol);
        }
        if site.role == OccurrenceRole::Reference
            && site.syntax_kind == "typescript.member_name.reference"
            && matches!(site.target, OccurrenceTarget::Unresolved{text_hash} if text_hash==site.syntactic_text_hash)
            && site.evidence.source.as_ref() == Some(&site.source)
            && producers
                .get(&site.provenance)
                .is_some_and(|p| native_producer(p, document))
        {
            references
                .entry(site.source.span())
                .and_modify(|row| *row = None)
                .or_insert(Some(site));
        }
    }
    for field in document.entities.iter().chain(&plan.entities) {
        check_cancellation(cancellation)?;
        let computed = field.kind == EntityKind::Field
            && field.flags == [rootlight_ir::EntityFlag::Synthetic]
            && field.canonical_name == "<computed-property>";
        let export_value = exported.contains(&field.id)
            && matches!(
                field.kind,
                EntityKind::Variable | EntityKind::Constant | EntityKind::Function
            );
        if field.language != "typescript"
            || (!export_value
                && !matches!(
                    field.kind,
                    EntityKind::Class
                        | EntityKind::Field
                        | EntityKind::Method
                        | EntityKind::Function
                ))
            || (!computed && field.flags.contains(&rootlight_ir::EntityFlag::Synthetic))
            || !producers
                .get(&field.provenance)
                .is_some_and(|p| native_producer(p, document))
        {
            continue;
        }
        let Some(source) = &field.evidence.source else {
            continue;
        };
        if field.kind == EntityKind::Class {
            fields.classes.insert(field.id, source);
            continue;
        }
        let Some(definition) = definitions.get(&field.id).copied().flatten() else {
            continue;
        };
        let name = definition.source.span();
        let span = source.span();
        if computed {
            if definition.provenance == field.provenance
                && definition.syntax_kind == COMPUTED_FIELD_DEFINITION
                && source.content_hash() == definition.source.content_hash()
                && span.file() == name.file()
                && span.start_byte() == name.start_byte()
                && name.end_byte() < span.end_byte()
            {
                fields
                    .computed
                    .entry((span, name))
                    .and_modify(|row| *row = None)
                    .or_insert(Some(FieldSite {
                        entity: field,
                        definition,
                    }));
            }
            continue;
        }
        if definition.provenance == field.provenance
            && source.repository() == definition.source.repository()
            && source.generation() == definition.source.generation()
            && source.content_hash() == definition.source.content_hash()
            && span.file() == name.file()
            && span.start_byte() <= name.start_byte()
            && span.end_byte() >= name.end_byte()
        {
            let site = FieldSite {
                entity: field,
                definition,
            };
            if export_value {
                fields
                    .exported_values
                    .entry(name)
                    .and_modify(|row| *row = None)
                    .or_insert(Some(site));
            }
            if matches!(
                field.kind,
                EntityKind::Field | EntityKind::Method | EntityKind::Function
            ) {
                fields
                    .members
                    .entry(name)
                    .and_modify(|row| *row = None)
                    .or_insert(Some(site));
            }
        }
        if field.kind != EntityKind::Field {
            continue;
        }
        let owner = match field.container {
            Some(rootlight_ir::ContainerRef::Entity(owner)) => Some(owner),
            _ => None,
        };
        let evidence_and_owner = (definition.evidence.source.as_ref(), definition.enclosing);
        // Structural Definitions cite the declaration. Deep Definitions cite
        // the exact name and are enclosed by their own Field.
        if definition.provenance != field.provenance
            || (evidence_and_owner != (Some(source), owner)
                && evidence_and_owner != (Some(&definition.source), Some(field.id)))
        {
            continue;
        }
        fields
            .sites
            .entry((source.span(), definition.source.span()))
            .and_modify(|row| *row = None)
            .or_insert(Some(FieldSite {
                entity: field,
                definition,
            }));
    }
    let mut profiles = BTreeMap::new();
    let mut profile_sizes = BTreeMap::new();
    let mut applicable = BTreeMap::<rootlight_ids::FileId, Vec<&str>>::new();
    let mut candidates =
        BTreeMap::<(bool, SourceSpan), BTreeMap<&str, Option<TypeScriptCompilerProperty>>>::new();
    for program in &result.programs {
        check_cancellation(cancellation)?;
        let admitted = profile(document, request, result, program, &files, cancellation)?;
        if let Some(profile) = admitted.as_ref() {
            profile_sizes.insert(
                program.id.as_str(),
                serde_json::to_vec(profile)
                    .map_err(|_| FirstSliceError::Identity)?
                    .len(),
            );
        }
        profiles.insert(program.id.as_str(), admitted);
        for member in &program.source_files {
            if let Some(file) = member.path.strip_prefix(PROJECT).and_then(|p| files.get(p)) {
                applicable
                    .entry(file.id)
                    .or_default()
                    .push(program.id.as_str());
            }
        }
        for observation in program
            .property_bindings
            .iter()
            .flatten()
            .chain(program.member_bindings.iter().flatten())
        {
            check_cancellation(cancellation)?;
            let Some(source_file) = observation
                .source
                .strip_prefix(PROJECT)
                .and_then(|p| files.get(p))
            else {
                continue;
            };
            let Some(snapshot) = snapshots.get(&source_file.id).copied() else {
                continue;
            };
            let Some(member) =
                super::keys::reference(document, snapshot, observation.member, cancellation)?
            else {
                continue;
            };
            let candidate = candidate(
                document,
                observation,
                &references,
                &fields,
                &files,
                &snapshots,
                cancellation,
            )?;
            candidates
                .entry((observation.kind.reference_only(), member.span()))
                .or_default()
                .entry(program.id.as_str())
                .and_modify(|value| *value = None)
                .or_insert(candidate);
        }
    }
    let mut capture_parents = plan
        .extensions
        .iter()
        .filter(|e| e.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
        .map(|e| FactRef::Fact(e.id))
        .collect::<Vec<_>>();
    capture_parents.push(FactRef::Fact(compiler.id));
    let capture = rootlight_ir::new_typescript_compiler_property_capture(
        document.repository,
        document.generation,
        compiler.id,
        &capture_parents,
    )
    .map_err(|_| FirstSliceError::Identity)?;
    usage = match IrDocumentUsage::measure_extension(&capture, limits)
        .and_then(|extra| usage.checked_add(extra, limits))
    {
        Ok(usage) => usage,
        Err(IrDocumentUsageError::Validation(_)) => return Ok(Vec::new()),
        Err(_) => return Err(FirstSliceError::Limits),
    };
    let mut output = Vec::new();
    let mut emitted = BTreeSet::new();
    let mut effects_proofs = 0;
    for ((member_only, member), by_program) in candidates {
        check_cancellation(cancellation)?;
        if output.len() >= MAX_MEMBER_PROOFS {
            break;
        }
        if (!member_only && effects_proofs >= MAX_PROOFS) || emitted.contains(&member) {
            continue;
        }
        let Some(ids) = applicable.get(&member.file()) else {
            continue;
        };
        let mut selected = None;
        let mut selected_profiles = Vec::new();
        let mut profile_bytes = 0usize;
        let mut complete = true;
        for id in ids {
            let Some(profile) = profiles.get(id).and_then(Option::as_ref) else {
                complete = false;
                break;
            };
            let Some(proof) = by_program.get(id).and_then(Option::as_ref) else {
                complete = false;
                break;
            };
            if selected.as_ref().is_some_and(|previous| previous != proof) {
                complete = false;
                break;
            }
            selected = Some(proof.clone());
            profile_bytes = profile_bytes
                .checked_add(*profile_sizes.get(id).ok_or(FirstSliceError::Identity)?)
                .and_then(|bytes| bytes.checked_add(1))
                .ok_or(FirstSliceError::Limits)?;
            selected_profiles.push(profile);
        }
        let Some(mut proof) = selected.filter(|_| complete && !selected_profiles.is_empty()) else {
            continue;
        };
        proof.inventory = inventory;
        proof.context = compiler.build_context.digest();
        proof.bundle = compiler.binary_digest;
        if !fits_profiles(&proof, profile_bytes)? {
            continue;
        }
        proof.profiles = selected_profiles.into_iter().cloned().collect();
        let snapshot = snapshots[&member.file()];
        let full = SourceRef::new(
            document.repository,
            document.generation,
            SourceSpan::new(
                member.file(),
                proof.receiver.start_byte(),
                member.end_byte(),
            )
            .map_err(|_| FirstSliceError::Identity)?,
            snapshot.content_hash(),
            None,
        );
        let mut derivation = vec![
            FactRef::Fact(compiler.id),
            FactRef::Fact(capture.id),
            FactRef::Fact(proof.native_provenance),
        ];
        for export in proof
            .alternatives
            .iter()
            .filter_map(|row| row.export_site.as_ref())
        {
            let reference = fields
                .exports
                .get(&export.span())
                .copied()
                .flatten()
                .ok_or(FirstSliceError::Identity)?;
            derivation.push(FactRef::Fact(reference.id));
        }
        let envelope = new_typescript_compiler_property_envelope(
            document.repository,
            document.generation,
            compiler.id,
            full,
            &proof,
            &derivation,
        )
        .map_err(|_| FirstSliceError::Identity)?;
        let next = IrDocumentUsage::measure_extension(&envelope, limits)
            .and_then(|extra| usage.clone().checked_add(extra, limits));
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
        emitted.insert(member);
        effects_proofs += usize::from(!member_only);
        usage = next;
    }
    if !output.is_empty() {
        admission(super::projection::retained_memory_bytes(&capture)?)?;
        output
            .try_reserve_exact(1)
            .map_err(|_| FirstSliceError::Limits)?;
        output.push(capture);
    }
    Ok(output)
}

fn native_producer(producer: &ProvenanceRecord, document: &NormalizedIrDocument) -> bool {
    matches!(
        producer.producer_kind,
        ProducerKind::Parser | ProducerKind::Derivation
    ) && producer.language == "typescript"
        && producer.repository == document.repository
        && producer.generation == document.generation
}

fn candidate(
    document: &NormalizedIrDocument,
    observed: &TypeScriptProgramPropertyBinding,
    references: &BTreeMap<SourceSpan, Option<&OccurrenceRecord>>,
    fields: &FieldIndex<'_>,
    files: &BTreeMap<&str, &FileRecord>,
    snapshots: &BTreeMap<rootlight_ids::FileId, &SourceSnapshot>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerProperty>, FirstSliceError> {
    let project = |target| {
        candidate_for_target(
            document,
            (observed, target),
            references,
            fields,
            files,
            snapshots,
            cancellation,
        )
    };
    let targets = std::iter::once(&observed.target).chain(&observed.alternatives);
    let Some(first) = targets
        .clone()
        .find(|target| target.export_binding.is_none())
    else {
        return Ok(None);
    };
    let Some(mut proof) = project(first)? else {
        return Ok(None);
    };
    if observed.alternatives.is_empty() {
        return Ok(Some(proof));
    }
    let mut declarations = vec![TypeScriptCompilerPropertyDeclaration {
        target: proof.target,
        declaration: proof.declaration,
        declaration_name: proof.declaration_name,
        export_site: None,
    }];
    for other in targets.filter(|target| !std::ptr::eq(*target, first)) {
        if other.export_binding.is_some() {
            let Some(declaration) = export_alternative(
                document,
                observed,
                other,
                fields,
                files,
                snapshots,
                cancellation,
            )?
            else {
                return Ok(None);
            };
            declarations.push(declaration);
            continue;
        }
        let Some(other) = project(other)? else {
            return Ok(None);
        };
        declarations.push(TypeScriptCompilerPropertyDeclaration {
            target: other.target,
            declaration: other.declaration,
            declaration_name: other.declaration_name,
            export_site: None,
        });
    }
    declarations.sort_unstable_by(|a, b| {
        a.export_site
            .is_some()
            .cmp(&b.export_site.is_some())
            .then_with(|| a.declaration_name.cmp(&b.declaration_name))
    });
    let mut declarations = declarations.into_iter();
    let primary = declarations.next().ok_or(FirstSliceError::Identity)?;
    proof.target = primary.target;
    proof.declaration = primary.declaration;
    proof.declaration_name = primary.declaration_name;
    proof.alternatives = declarations.collect();
    Ok(Some(proof))
}

fn export_alternative(
    document: &NormalizedIrDocument,
    observed: &TypeScriptProgramPropertyBinding,
    selected: &TypeScriptProgramPropertyTarget,
    fields: &FieldIndex<'_>,
    files: &BTreeMap<&str, &FileRecord>,
    snapshots: &BTreeMap<FileId, &SourceSnapshot>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerPropertyDeclaration>, FirstSliceError> {
    let Some(export) = &selected.export_binding else {
        return Ok(None);
    };
    let read = |path: &str, range| {
        let Some(file) = path
            .strip_prefix(PROJECT)
            .and_then(|path| files.get(path))
            .filter(|file| file.language == "typescript")
        else {
            return Ok(None);
        };
        let Some(snapshot) = snapshots.get(&file.id) else {
            return Ok(None);
        };
        super::keys::reference(document, snapshot, range, cancellation)
    };
    let (Some(site), Some(declaration_name)) = (
        read(&selected.path, selected.name)?,
        read(&export.path, export.name)?,
    ) else {
        return Ok(None);
    };
    let Some(reference) = fields.exports.get(&site.span()).copied().flatten() else {
        return Ok(None);
    };
    let Some(binding) = fields
        .exported_values
        .get(&declaration_name.span())
        .copied()
        .flatten()
    else {
        return Ok(None);
    };
    let Some(declaration) = binding.entity.evidence.source.clone() else {
        return Ok(None);
    };
    if reference.source != site
        || reference.syntactic_text_hash != content_hash(observed.name.as_bytes())
        || reference.target
            != (OccurrenceTarget::Resolved {
                symbol: binding.entity.id,
            })
        || binding.definition.source != declaration_name
    {
        return Ok(None);
    }
    Ok(Some(TypeScriptCompilerPropertyDeclaration {
        target: binding.entity.id,
        declaration,
        declaration_name,
        export_site: Some(site),
    }))
}

fn candidate_for_target(
    document: &NormalizedIrDocument,
    (observed, selected): (
        &TypeScriptProgramPropertyBinding,
        &TypeScriptProgramPropertyTarget,
    ),
    references: &BTreeMap<SourceSpan, Option<&OccurrenceRecord>>,
    fields: &FieldIndex<'_>,
    files: &BTreeMap<&str, &FileRecord>,
    snapshots: &BTreeMap<rootlight_ids::FileId, &SourceSnapshot>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerProperty>, FirstSliceError> {
    let Some(source_file) = observed
        .source
        .strip_prefix(PROJECT)
        .and_then(|p| files.get(p))
    else {
        return Ok(None);
    };
    let Some(target_file) = selected
        .path
        .strip_prefix(PROJECT)
        .and_then(|p| files.get(p))
    else {
        return Ok(None);
    };
    if source_file.language != "typescript" || target_file.language != "typescript" {
        return Ok(None);
    }
    let Some(snapshot) = snapshots.get(&source_file.id).copied() else {
        return Ok(None);
    };
    let Some(target_snapshot) = snapshots.get(&target_file.id).copied() else {
        return Ok(None);
    };
    let Some(member) = super::keys::reference(document, snapshot, observed.member, cancellation)?
    else {
        return Ok(None);
    };
    let Some(receiver) =
        super::keys::reference(document, snapshot, observed.receiver, cancellation)?
    else {
        return Ok(None);
    };
    let Some(reference) = references.get(&member.span()).copied().flatten() else {
        return Ok(None);
    };
    let Some(declaration) = super::keys::reference(
        document,
        target_snapshot,
        selected.declaration,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let Some(declaration_name) =
        super::keys::reference(document, target_snapshot, selected.name, cancellation)?
    else {
        return Ok(None);
    };
    let assignment_owner = if let Some(owner) = selected.assignment_owner {
        let Some(source) = super::keys::reference(document, target_snapshot, owner, cancellation)?
        else {
            return Ok(None);
        };
        Some(source)
    } else {
        None
    };
    let member_only = observed.kind == TypeScriptProgramPropertyKind::MemberDeclaration;
    let computed = observed.kind == TypeScriptProgramPropertyKind::ComputedMemberDeclaration;
    let selected = if computed {
        fields
            .computed
            .get(&(declaration.span(), declaration_name.span()))
    } else if member_only {
        fields.members.get(&declaration_name.span())
    } else {
        fields
            .sites
            .get(&(declaration.span(), declaration_name.span()))
    };
    let Some(site) = selected.copied().flatten() else {
        return Ok(None);
    };
    let target = site.entity;
    let declaration = if member_only {
        if declaration != declaration_name || site.definition.source != declaration_name {
            return Ok(None);
        }
        target
            .evidence
            .source
            .clone()
            .ok_or(FirstSliceError::Identity)?
    } else {
        declaration
    };
    let owner = match target.container {
        Some(rootlight_ir::ContainerRef::Entity(owner)) => fields.classes.get(&owner).copied(),
        _ => None,
    };
    let syntax = site.definition.syntax_kind.as_str();
    let (kind, matches_definition) = match observed.kind {
        TypeScriptProgramPropertyKind::MemberDeclaration => {
            (TypeScriptCompilerPropertyKind::MemberDeclaration, true)
        }
        TypeScriptProgramPropertyKind::ComputedMemberDeclaration => (
            TypeScriptCompilerPropertyKind::ComputedMemberDeclaration,
            site.definition.source == declaration_name
                && target.evidence.source.as_ref() == Some(&declaration),
        ),
        TypeScriptProgramPropertyKind::ObjectAssignmentDeclaration => (
            TypeScriptCompilerPropertyKind::ObjectAssignmentDeclaration,
            syntax == super::callable_fields::OBJECT_DEFINITION
                && assignment_owner.is_some()
                && member == declaration_name
                && site.definition.source == declaration_name
                && target.evidence.source.as_ref() == Some(&declaration),
        ),
        TypeScriptProgramPropertyKind::CallableAssignmentDeclaration => (
            TypeScriptCompilerPropertyKind::CallableAssignmentDeclaration,
            syntax == super::callable_fields::DEFINITION
                && assignment_owner.is_some()
                && site.definition.source == declaration_name
                && target.evidence.source.as_ref() == Some(&declaration),
        ),
        TypeScriptProgramPropertyKind::PropertySignature => (
            TypeScriptCompilerPropertyKind::PropertySignature,
            syntax != PARAMETER_PROPERTY_DEFINITION
                && !(syntax == CLASS_FIELD_DEFINITION && owner.is_some()),
        ),
        TypeScriptProgramPropertyKind::ParameterProperty => (
            TypeScriptCompilerPropertyKind::ParameterProperty,
            syntax == PARAMETER_PROPERTY_DEFINITION && owner.is_some(),
        ),
        TypeScriptProgramPropertyKind::PropertyDeclaration
        | TypeScriptProgramPropertyKind::InstancePropertyDeclaration => {
            let lexical_this = observed.kind == TypeScriptProgramPropertyKind::PropertyDeclaration;
            let kind = if lexical_this {
                TypeScriptCompilerPropertyKind::PropertyDeclaration
            } else {
                TypeScriptCompilerPropertyKind::InstancePropertyDeclaration
            };
            (
                kind,
                syntax == CLASS_FIELD_DEFINITION
                    && target.evidence.source.as_ref() == Some(&declaration)
                    && site.definition.source == declaration_name
                    && owner.is_some_and(|source| {
                        let span = source.span();
                        let target = declaration.span();
                        source.repository() == declaration.repository()
                            && source.generation() == declaration.generation()
                            && source.content_hash() == declaration.content_hash()
                            && span.file() == target.file()
                            && span.start_byte() <= target.start_byte()
                            && span.end_byte() >= target.end_byte()
                            && (!lexical_this
                                || (span.file() == member.span().file()
                                    && span.start_byte() <= receiver.span().start_byte()
                                    && span.end_byte() >= member.span().end_byte()))
                    }),
            )
        }
    };
    if !matches_definition
        || reference.source != member
        || reference.syntactic_text_hash != content_hash(observed.name.as_bytes())
        || (!computed && target.canonical_name != observed.name)
    {
        return Ok(None);
    }
    Ok(Some(TypeScriptCompilerProperty {
        receiver: receiver.span(),
        member: member.span(),
        name: observed.name.clone(),
        native_provenance: reference.provenance,
        kind,
        target: target.id,
        declaration,
        declaration_name,
        assignment_owner,
        alternatives: Vec::new(),
        inventory: ContentHash::from_bytes([0; 32]),
        context: ContentHash::from_bytes([0; 32]),
        bundle: ContentHash::from_bytes([0; 32]),
        profiles: Vec::new(),
    }))
}

pub(super) fn profile(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
    program: &TypeScriptCapturedProgram,
    files: &BTreeMap<&str, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerPropertyProfile>, FirstSliceError> {
    if program
        .effective_options
        .get("noEmit")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
        || !request
            .profiles
            .iter()
            .any(|p| p.id == program.id && p.config_path == program.config_path)
        || program
            .configuration_diagnostics
            .as_ref()
            .is_none_or(|rows| rows.iter().any(|d| d.category == "error"))
    {
        return Ok(None);
    }
    let Some(end) = program.configuration_lookup_end else {
        return Ok(None);
    };
    let Some(all) = result.lookups.get(program.lookup_start..program.lookup_end) else {
        return Ok(None);
    };
    for lookup in all {
        check_cancellation(cancellation)?;
        if lookup.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Ok(None);
        }
    }
    let Some(configuration) = result.lookups.get(program.lookup_start..end) else {
        return Ok(None);
    };
    let mut configuration_sources = Vec::new();
    for lookup in configuration {
        check_cancellation(cancellation)?;
        if lookup.operation != TypeScriptProgramLookupOperation::ReadFile
            || lookup.outcome != TypeScriptProgramLookupOutcome::Present
        {
            continue;
        }
        let Some(file) = lookup
            .path
            .strip_prefix(PROJECT)
            .and_then(|p| files.get(p))
            .copied()
        else {
            return Ok(None);
        };
        if file.byte_length == 0 {
            return Ok(None);
        }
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
    if configuration_sources.len() > 128 {
        return Ok(None);
    }
    Ok(Some(TypeScriptCompilerPropertyProfile {
        id: program.id.clone(),
        configuration_sources,
        effective_options: content_hash(
            &serde_json::to_vec(&program.effective_options)
                .map_err(|_| FirstSliceError::Identity)?,
        ),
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

fn fits_profiles(
    proof: &TypeScriptCompilerProperty,
    profile_bytes: usize,
) -> Result<bool, FirstSliceError> {
    let bytes = serde_json::to_vec(proof)
        .map_err(|_| FirstSliceError::Identity)?
        .len()
        .checked_add(profile_bytes.saturating_sub(1))
        .ok_or(FirstSliceError::Limits)?;
    Ok(bytes <= rootlight_ir::MAX_TYPESCRIPT_COMPILER_PROPERTY_BYTES)
}
