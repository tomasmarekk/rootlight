//! Property declaration authority requires every applicable actual Program.
//! Full lookup intervals and source members are checked once per selection;
//! this stage never turns a property type or signature into a runtime callee.

use super::*;
use rootlight_ir::{
    AnalysisTier, FactDomain, FactRef, NormalizedIrDocument, OccurrenceTarget, SkippedRegion,
    SkippedRegionReason, SourceRef, TypeScriptCompilerProperty, TypeScriptCompilerPropertyKind,
    decode_typescript_compiler_property_envelope, derive_skipped_region_id,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const RULE: &str = "typescript-compiler-property-v1.host-selected-programs";
pub(crate) const REFERENCE: &str = "typescript.member_name.reference";
pub(crate) const ASSIGNMENT_WRITE: &str = "typescript.unproved_member_assign_write.reference";
const MEMBER_EFFECT_GAP: &str = "ecmascript-member-effect-binding-and-legality-unavailable";
const PROJECT: &str = "/__rootlight_project__/";
const PARAMETER_PROPERTY_DEFINITION: &str = "typescript.parameter_property_field.definition";
const CLASS_FIELD_DEFINITION: &str = "typescript.property_identifier.definition";
const COMPUTED_FIELD_DEFINITION: &str = "typescript.computed_source_field.definition";
const ASSIGNED_FIELD_DEFINITION: &str = "typescript.callable_assignment_field.definition";
const OBJECT_FIELD_DEFINITION: &str = "typescript.object_assignment_field.definition";
const MAX_PROGRAM_OBSERVATIONS: usize = 4096;
const MAX_PROGRAM_MEMBER_OBSERVATIONS: usize = 8192;

pub(super) mod package_context;

pub(crate) struct Proof {
    pub(crate) certificate: TypeScriptCompilerProperty,
    pub(crate) envelope: ExtensionEnvelope,
    pub(crate) reference: OccurrenceRecord,
    pub(crate) target: EntityRecord,
    pub(crate) target_definition: OccurrenceRecord,
    pub(crate) alternatives: Vec<(EntityRecord, OccurrenceRecord)>,
    pub(crate) compiler: ProvenanceRecord,
    pub(crate) assignment: Option<NativeAssignment>,
}

/// A parser Write, its paired Read if written, and their full-operation gap.
pub(crate) struct NativeAssignment {
    pub(crate) ordinal: usize,
    pub(crate) write: OccurrenceRecord,
    pub(crate) read: Option<(usize, OccurrenceRecord)>,
    pub(crate) gap: SkippedRegion,
    pub(crate) typed_identifier: bool,
}

impl NativeAssignment {
    /// Counts the native occurrences that must be admitted as one operation.
    pub(crate) fn effect_count(&self) -> usize {
        1 + usize::from(self.read.is_some())
    }
}

/// Returns the eligible operator label of a dotted TypeScript Read or Write.
pub(crate) fn paired_member_operator(occurrence: &OccurrenceRecord) -> Option<&str> {
    let expected = match occurrence.role {
        OccurrenceRole::Read => "read",
        OccurrenceRole::Write => "write",
        _ => return None,
    };
    if !occurrence.syntax_kind.starts_with("typescript.") {
        return None;
    }
    let (operator, action) = crate::engine::member_effect_parts(&occurrence.syntax_kind)?;
    // Prefix operations start before the certified access. Eager assignments
    // and postfix updates share the plain assignment's exact left boundary.
    (action == expected
        && !operator.starts_with("subscript_")
        && !matches!(
            operator,
            "assign" | "delete" | "prefix_increment" | "prefix_decrement"
        ))
    .then_some(operator)
}

/// Tests whether the two roles are exact peers for one member operation.
pub(crate) fn paired_member_effects(read: &OccurrenceRecord, write: &OccurrenceRecord) -> bool {
    read.role == OccurrenceRole::Read
        && write.role == OccurrenceRole::Write
        && paired_member_operator(read)
            .is_some_and(|operator| paired_member_operator(write) == Some(operator))
        && read.repository == write.repository
        && read.generation == write.generation
        && read.file == write.file
        && read.source == write.source
        && read.enclosing == write.enclosing
        && read.target == write.target
        && read.syntactic_text_hash == write.syntactic_text_hash
        && read.confidence == write.confidence
        && read.provenance == write.provenance
        && write.evidence.source.is_some()
        && read.evidence == write.evidence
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
    let Some(json) = capture.json(cancellation)? else {
        return Ok((Vec::new(), 0));
    };
    if !super::umd::header(json, capture) {
        return Ok((Vec::new(), 0));
    }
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
    let Some(programs) = program::Frame::build(json, &frame.files, cancellation)? else {
        return Ok((Vec::new(), 0));
    };
    let proofs = select_with_frame(
        document,
        preparation,
        &frame,
        capture,
        &programs,
        cancellation,
    )?;
    Ok((proofs, 0))
}

struct Program<'packet, 'frame> {
    id: &'packet str,
    frame: &'frame program::Program<'packet>,
    profile: Option<rootlight_ir::TypeScriptCompilerPropertyProfile>,
    observations: BTreeMap<(bool, SourceSpan), Option<&'packet Value>>,
}

pub(super) fn select_with_frame(
    document: &NormalizedIrDocument,
    preparation: &Preparation,
    frame: &super::SelectionFrame<'_>,
    capture: &super::compiler::Capture,
    programs: &program::Frame<'_>,
    cancellation: &Cancellation,
) -> Result<Vec<Proof>, ResolutionError> {
    if preparation.extensions.properties.is_empty() {
        return Ok(Vec::new());
    }
    frame.check(document)?;
    let occurrences = preparation
        .occurrences
        .as_ref()
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    occurrences.check_frame(&document.occurrences)?;
    let extensions = &preparation.extensions;
    extensions.check_frame(&document.extensions)?;
    let inputs = &programs.inputs;
    let Some(programs) = property_programs(programs, &frame.files, cancellation)? else {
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
    let envelopes = extensions.records(
        &extensions.properties,
        &document.extensions,
        rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE,
    )?;
    let property_captures = extensions.records(
        &extensions.property_captures,
        &document.extensions,
        rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE,
    )?;
    let shared_capture = if let [observed] = property_captures.as_slice() {
        let parents = capture.parents.iter().copied().collect::<Vec<_>>();
        rootlight_ir::new_typescript_compiler_property_capture(
            document.repository,
            document.generation,
            capture.provenance.id,
            &parents,
        )
        .ok()
        .filter(|expected| expected == *observed)
        .map(|anchor| FactRef::Fact(anchor.id))
    } else {
        None
    };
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
            let computed = proof.kind == TypeScriptCompilerPropertyKind::ComputedMemberDeclaration;
            let target_at =
                |id, declaration: &SourceRef, name: &SourceRef, export: Option<&SourceRef>| {
                    let target = *frame.entities.get(&id)?;
                    let definition = occurrences.definition(id, &document.occurrences)?;
                    let export_reference = if let Some(source) = export {
                        let site = occurrences
                            .member_export_reference(source.span(), &document.occurrences)?;
                        if site.source != *source
                            || site.evidence.source.as_ref() != Some(source)
                            || site.syntactic_text_hash != reference.syntactic_text_hash
                            || site.target != (OccurrenceTarget::Resolved { symbol: id })
                            || !frame
                                .files
                                .get(&site.file)
                                .is_some_and(|file| file.language == "typescript")
                            || !current(source, &frame.files)
                            || !frame.provenance.get(&site.provenance).is_some_and(|p| {
                                native_producer(p, document.repository, document.generation)
                            })
                        {
                            return None;
                        }
                        Some(site.id)
                    } else {
                        None
                    };
                    let named_definition = if export_reference.is_some() {
                        matches!(
                            target.kind,
                            EntityKind::Variable | EntityKind::Constant | EntityKind::Function
                        ) && !target.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                            && definition.syntactic_text_hash
                                == rootlight_ids::content_hash(target.canonical_name.as_bytes())
                    } else if computed {
                        target.kind == EntityKind::Field
                            && target.flags == [rootlight_ir::EntityFlag::Synthetic]
                            && target.canonical_name == "<computed-property>"
                            && definition.syntax_kind == COMPUTED_FIELD_DEFINITION
                            && definition.syntactic_text_hash
                                == rootlight_ids::content_hash(target.display_name.as_bytes())
                    } else {
                        !target.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                            && target.canonical_name == proof.name
                            && definition.syntactic_text_hash == reference.syntactic_text_hash
                    };
                    (frame.files.get(&declaration.span().file())?.language == "typescript"
                        && current(declaration, &frame.files)
                        && current(name, &frame.files)
                        && target.language == "typescript"
                        && named_definition
                        && target.evidence.source.as_ref() == Some(declaration)
                        && frame.provenance.get(&target.provenance).is_some_and(|p| {
                            native_producer(p, document.repository, document.generation)
                        })
                        && definition.provenance == target.provenance
                        && definition.source == *name)
                        .then_some((target, definition, export_reference))
                };
            let (target, definition, _) = target_at(
                proof.target,
                &proof.declaration,
                &proof.declaration_name,
                None,
            )?;
            if let Some(owner_name) = &proof.assignment_owner {
                let Some(ContainerRef::Entity(owner_id)) = target.container else {
                    return None;
                };
                let owner = *frame.entities.get(&owner_id)?;
                let owner_site = occurrences.definition(owner_id, &document.occurrences)?;
                let producer = *frame.provenance.get(&target.provenance)?;
                let expected_rule =
                    if proof.kind == TypeScriptCompilerPropertyKind::ObjectAssignmentDeclaration {
                        if owner.kind == EntityKind::Function {
                            return None;
                        }
                        "typescript.object-assignment-field/1"
                    } else {
                        "typescript.callable-assignment-field/1"
                    };
                if owner.language != "typescript"
                    || !matches!(
                        owner.kind,
                        EntityKind::Function | EntityKind::Variable | EntityKind::Constant
                    )
                    || owner.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                    || owner_site.source != *owner_name
                    || owner_site.provenance != owner.provenance
                    || !current(owner_name, &frame.files)
                    || producer.rule.as_deref() != Some(expected_rule)
                    || !producer
                        .derivation_parents
                        .contains(&FactRef::Fact(owner_site.id))
                    || !producer
                        .derivation_parents
                        .contains(&FactRef::Entity(owner_id))
                    || !producer
                        .derivation_parents
                        .contains(&FactRef::Fact(capture.provenance.id))
                {
                    return None;
                }
            }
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
                TypeScriptCompilerPropertyKind::MemberDeclaration => {
                    matches!(
                        target.kind,
                        EntityKind::Field | EntityKind::Method | EntityKind::Function
                    )
                }
                TypeScriptCompilerPropertyKind::ComputedMemberDeclaration => {
                    target.kind == EntityKind::Field
                }
                TypeScriptCompilerPropertyKind::ObjectAssignmentDeclaration => {
                    target.kind == EntityKind::Field
                        && definition.syntax_kind == OBJECT_FIELD_DEFINITION
                }
                TypeScriptCompilerPropertyKind::CallableAssignmentDeclaration => {
                    target.kind == EntityKind::Field
                        && definition.syntax_kind == ASSIGNED_FIELD_DEFINITION
                }
                TypeScriptCompilerPropertyKind::PropertySignature => {
                    definition.syntax_kind != PARAMETER_PROPERTY_DEFINITION
                        && !(definition.syntax_kind == CLASS_FIELD_DEFINITION
                            && class_source().is_some())
                }
                TypeScriptCompilerPropertyKind::ParameterProperty => {
                    definition.syntax_kind == PARAMETER_PROPERTY_DEFINITION
                        && class_source().is_some()
                }
                TypeScriptCompilerPropertyKind::PropertyDeclaration
                | TypeScriptCompilerPropertyKind::InstancePropertyDeclaration => {
                    let lexical_this =
                        proof.kind == TypeScriptCompilerPropertyKind::PropertyDeclaration;
                    definition.syntax_kind == CLASS_FIELD_DEFINITION
                        && class_source().is_some_and(|source| {
                            let span = source.span();
                            let declaration = proof.declaration.span();
                            let access = full.span();
                            span.start_byte() <= declaration.start_byte()
                                && span.end_byte() >= declaration.end_byte()
                                && (!lexical_this
                                    || (span.file() == access.file()
                                        && span.start_byte() <= access.start_byte()
                                        && span.end_byte() >= access.end_byte()))
                        })
                }
            };
            let mut expected = if let Some(anchor) =
                shared_capture.filter(|anchor| envelope.evidence.derivation.contains(anchor))
            {
                BTreeSet::from([FactRef::Fact(capture.provenance.id), anchor])
            } else {
                capture.parents.clone()
            };
            expected.extend([
                FactRef::File(full.span().file()),
                FactRef::File(proof.declaration.span().file()),
                FactRef::Entity(proof.target),
                FactRef::Fact(proof.native_provenance),
            ]);
            let mut alternatives = Vec::new();
            for other in &proof.alternatives {
                let (target, definition, export_reference) = target_at(
                    other.target,
                    &other.declaration,
                    &other.declaration_name,
                    other.export_site.as_ref(),
                )?;
                if let Some((source, fact)) = other.export_site.as_ref().zip(export_reference) {
                    expected.extend([FactRef::File(source.span().file()), FactRef::Fact(fact)]);
                } else if !matches!(
                    target.kind,
                    EntityKind::Field | EntityKind::Method | EntityKind::Function
                ) {
                    return None;
                }
                expected.extend([
                    FactRef::File(other.declaration.span().file()),
                    FactRef::Entity(other.target),
                ]);
                alternatives.push((target.clone(), definition.clone()));
            }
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
                || !current(full, &frame.files)
                || !current(&reference.source, &frame.files)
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
                || (!proof.kind.reference_only() && target.kind != EntityKind::Field)
                || !valid_declaration_kind
                || (!proof.kind.reference_only()
                    && evidence_and_owner != (Some(&proof.declaration), owner)
                    && evidence_and_owner != (Some(&proof.declaration_name), Some(target.id)))
            {
                return None;
            }
            if !agreement(&proof, full, &programs, inputs, &frame.files) {
                return None;
            }
            let typed_identifier = proof.kind
                == TypeScriptCompilerPropertyKind::InstancePropertyDeclaration
                || (proof.kind.assignment_declaration()
                    && proof.member == proof.declaration_name.span());
            let assignment = if typed_identifier
                || proof.kind == TypeScriptCompilerPropertyKind::PropertyDeclaration
            {
                native_assignment(
                    occurrences,
                    document,
                    frame,
                    reference,
                    full,
                    typed_identifier,
                )
            } else {
                None
            };
            Some(Proof {
                certificate: proof,
                envelope: envelope.clone(),
                reference: reference.clone(),
                target: target.clone(),
                target_definition: definition.clone(),
                alternatives,
                compiler: capture.provenance.clone(),
                assignment,
            })
        })();
        if let Some(proof) = selected {
            output
                .try_reserve(1)
                .map_err(|_| ResolutionError::CountOverflow)?;
            output.push(proof);
        }
    }
    Ok(output)
}

fn native_assignment(
    occurrences: &SourceOccurrences,
    document: &NormalizedIrDocument,
    frame: &SelectionFrame<'_>,
    reference: &OccurrenceRecord,
    access: &SourceRef,
    typed_identifier: bool,
) -> Option<NativeAssignment> {
    let span = reference.source.span();
    let (ordinal, write, read) = if let Some((ordinal, write)) =
        occurrences.member_assignment(span, &document.occurrences)
    {
        (ordinal, write, None)
    } else {
        let [(ordinal, write), read] = occurrences.member_compound(span, &document.occurrences)?;
        (ordinal, write, Some(read))
    };
    let operation = write.evidence.source.as_ref()?;
    let parser = frame.provenance.get(&write.provenance)?;
    if write.repository != reference.repository
        || write.generation != reference.generation
        || write.file != reference.file
        || write.source != reference.source
        || (write.enclosing != reference.enclosing
            && !(typed_identifier
                && typed_scope_in_file_module(frame, reference, write, operation)))
        || write.syntactic_text_hash != reference.syntactic_text_hash
        || write.target != reference.target
        || parser.repository != write.repository
        || parser.generation != write.generation
        || parser.language != "typescript"
        || parser.producer_kind != ProducerKind::Parser
        || parser.producer.name() != "rootlight-first-slice-treesitter"
        || parser.tier != AnalysisTier::TierD
        || parser.rule.is_some()
        || operation.span().file() != write.file
        || operation.span().start_byte() != access.span().start_byte()
        || operation.span().end_byte() <= write.source.span().end_byte()
        || !current(operation, &frame.files)
        || !write.evidence.derivation.is_empty()
    {
        return None;
    }
    let mut gap = SkippedRegion {
        id: FactId::from_bytes([0; 20]),
        repository: write.repository,
        generation: write.generation,
        source: write.source.clone(),
        domain: FactDomain::Relations,
        reason: SkippedRegionReason::UnsupportedConstruct,
        detail: MEMBER_EFFECT_GAP.to_owned(),
        provenance: write.provenance,
        evidence: write.evidence.clone(),
    };
    gap.id = derive_skipped_region_id(&gap).ok()?;
    Some(NativeAssignment {
        ordinal,
        write: write.clone(),
        read: read.map(|(ordinal, read)| (ordinal, read.clone())),
        gap,
        typed_identifier,
    })
}

fn typed_scope_in_file_module(
    frame: &SelectionFrame<'_>,
    reference: &OccurrenceRecord,
    write: &OccurrenceRecord,
    operation: &SourceRef,
) -> bool {
    // Project lexical scopes can own References inside anonymous callbacks
    // where the native parser has only a file Module for the effect.
    let Some(scope) = reference.enclosing.and_then(|id| frame.entities.get(&id)) else {
        return false;
    };
    let Some(module_id) = write.enclosing else {
        return false;
    };
    let Some(producer) = frame.provenance.get(&scope.provenance) else {
        return false;
    };
    if scope.kind != EntityKind::Namespace
        || scope.language != "typescript"
        || !scope.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
        || scope.container != Some(ContainerRef::Entity(module_id))
        || scope.provenance != reference.provenance
        || producer.producer_kind != ProducerKind::Derivation
        || producer.producer.name() != "rootlight-project-semantics"
        || producer.tier != AnalysisTier::TierB
        || producer.rule.as_deref() != Some("rootlight.project-structural.v1")
        || !scope.evidence.source.as_ref().is_some_and(|source| {
            let span = source.span();
            span.file() == write.file
                && current(source, &frame.files)
                && span.start_byte() <= operation.span().start_byte()
                && span.end_byte() >= operation.span().end_byte()
        })
    {
        return false;
    }
    let (Some(module), Some(file)) = (frame.entities.get(&module_id), frame.files.get(&write.file))
    else {
        return false;
    };
    module.kind == EntityKind::Module
        && module.language == "typescript"
        && module.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
        && module.container == Some(ContainerRef::File(write.file))
        && module.provenance == scope.provenance
        && module.provenance == file.provenance
        && module.evidence.source.as_ref().is_some_and(|source| {
            file.evidence.source.as_ref() == Some(source)
                && source.span().file() == write.file
                && source.span().start_byte() == 0
                && source.span().end_byte() == file.byte_length
                && current(source, &frame.files)
        })
}

pub(super) fn program_work(json: &super::compiler::CaptureJson) -> Option<usize> {
    program::work(json)?.checked_add(row_work(json)?)
}

pub(super) fn row_work(json: &super::compiler::CaptureJson) -> Option<usize> {
    json.response["programs"]
        .as_array()
        .filter(|rows| rows.len() <= 16)?
        .iter()
        .try_fold(0usize, |work, program| {
            let observations = program["property_bindings"].as_array().map_or(0, Vec::len);
            let member_rows = program["member_bindings"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            let members = member_rows.len();
            if observations > MAX_PROGRAM_OBSERVATIONS || members > MAX_PROGRAM_MEMBER_OBSERVATIONS
            {
                return None;
            }
            member_rows.iter().try_fold(
                work.checked_add(observations)?.checked_add(members)?,
                |work, row| match row.get("alternatives") {
                    None => Some(work),
                    Some(rows) => {
                        let count = rows.as_array()?.len();
                        if count >= rootlight_ir::MAX_TYPESCRIPT_MEMBER_DECLARATIONS {
                            return None;
                        }
                        work.checked_add(count)
                    }
                },
            )
        })
}

fn property_programs<'packet, 'frame>(
    programs: &'frame program::Frame<'packet>,
    files: &BTreeMap<FileId, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<Vec<Program<'packet, 'frame>>>, ResolutionError> {
    let mut output = Vec::new();
    for program in &programs.programs {
        cancellation.check()?;
        let packet = program.packet;
        let Some(id) = packet["id"].as_str() else {
            return Ok(None);
        };
        let rows = packet["property_bindings"].as_array();
        let members = packet["member_bindings"].as_array();
        let mut observations = BTreeMap::new();
        for (reference_only, rows, maximum) in [
            (false, rows, MAX_PROGRAM_OBSERVATIONS),
            (true, members, MAX_PROGRAM_MEMBER_OBSERVATIONS),
        ] {
            let Some(rows) = rows else { continue };
            if rows.len() > maximum {
                return Ok(None);
            }
            for row in rows {
                cancellation.check()?;
                let Some(path) = row["source"].as_str() else {
                    return Ok(None);
                };
                let Some(member) = physical(&row["member"], path, &programs.inputs, files) else {
                    return Ok(None);
                };
                if !program.members.contains(&member.file()) {
                    return Ok(None);
                }
                observations
                    .entry((reference_only, member))
                    .and_modify(|row| *row = None)
                    .or_insert(Some(row));
            }
        }
        // The common frame accepts authenticated library reads while parsing
        // configuration. Only physical project inputs become SourceRefs.
        let profile = if program.valid
            && packet["effective_options"]["noEmit"] == true
            && (rows.is_some() || members.is_some())
        {
            let mut configuration_sources = program.configurations.clone();
            configuration_sources.sort_unstable();
            let effective_options = rootlight_ids::content_hash(
                &serde_json::to_vec(&packet["effective_options"])
                    .map_err(|_| ResolutionError::CountOverflow)?,
            );
            Some(rootlight_ir::TypeScriptCompilerPropertyProfile {
                id: id.to_owned(),
                configuration_sources,
                effective_options,
            })
        } else {
            None
        };
        output.push(Program {
            id,
            frame: program,
            profile,
            observations,
        });
    }
    Ok(Some(output))
}

fn agreement(
    proof: &TypeScriptCompilerProperty,
    full: &SourceRef,
    programs: &[Program<'_, '_>],
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> bool {
    let source = full.span().file();
    let target = proof.declaration.span().file();
    let source_path = format!("{PROJECT}{}", files[&source].path);
    let target_path = format!("{PROJECT}{}", files[&target].path);
    let kind = match proof.kind {
        TypeScriptCompilerPropertyKind::MemberDeclaration => "member_declaration",
        TypeScriptCompilerPropertyKind::ComputedMemberDeclaration => "computed_member_declaration",
        TypeScriptCompilerPropertyKind::CallableAssignmentDeclaration => {
            "callable_assignment_declaration"
        }
        TypeScriptCompilerPropertyKind::ObjectAssignmentDeclaration => {
            "object_assignment_declaration"
        }
        TypeScriptCompilerPropertyKind::PropertySignature => "property_signature",
        TypeScriptCompilerPropertyKind::ParameterProperty => "parameter_property",
        TypeScriptCompilerPropertyKind::PropertyDeclaration => "property_declaration",
        TypeScriptCompilerPropertyKind::InstancePropertyDeclaration => {
            "instance_property_declaration"
        }
    };
    let reference_only = proof.kind.reference_only();
    let computed = proof.kind == TypeScriptCompilerPropertyKind::ComputedMemberDeclaration;
    let mut applicable = BTreeSet::new();
    for program in programs
        .iter()
        .filter(|p| p.frame.members.contains(&source))
    {
        applicable.insert(program.id);
        let Some(profile) = &program.profile else {
            return false;
        };
        if !program.frame.members.contains(&target)
            || (proof.kind != TypeScriptCompilerPropertyKind::PropertySignature
                && !(program.frame.reads.contains(&source)
                    && program.frame.reads.contains(&target)))
            || proof.profiles.iter().filter(|p| p.id == program.id).count() != 1
            || !proof.profiles.contains(profile)
        {
            return false;
        }
        let Some(row) = program
            .observations
            .get(&(reference_only, proof.member))
            .copied()
            .flatten()
        else {
            return false;
        };
        let selected_declaration =
            if proof.kind == TypeScriptCompilerPropertyKind::MemberDeclaration {
                proof.declaration_name.span()
            } else {
                proof.declaration.span()
            };
        if row["source"] != source_path
            || row["kind"] != kind
            || row["name"] != proof.name
            || physical(&row["access"], &source_path, inputs, files) != Some(full.span())
            || physical(&row["receiver"], &source_path, inputs, files) != Some(proof.receiver)
            || physical(&row["member"], &source_path, inputs, files) != Some(proof.member)
        {
            return false;
        }
        let alternatives = match row.get("alternatives") {
            None => &[][..],
            Some(values) => match values.as_array() {
                Some(values) => values.as_slice(),
                None => return false,
            },
        };
        if alternatives.len() != proof.alternatives.len() {
            return false;
        }
        if alternatives.is_empty() {
            if row["target"]["path"] != target_path
                || !row["target"]["export_binding"].is_null()
                || physical(&row["target"]["declaration"], &target_path, inputs, files)
                    != Some(selected_declaration)
                || physical(&row["target"]["name"], &target_path, inputs, files)
                    != Some(proof.declaration_name.span())
                || !declaration_text_matches(
                    &row["target"],
                    &target_path,
                    &proof.name,
                    computed,
                    inputs,
                )
                || match &proof.assignment_owner {
                    Some(source) => {
                        physical(
                            &row["target"]["assignment_owner"],
                            &target_path,
                            inputs,
                            files,
                        ) != Some(source.span())
                    }
                    None => !row["target"]["assignment_owner"].is_null(),
                }
            {
                return false;
            }
        } else if !member_set_agreement(
            proof,
            &row["target"],
            alternatives,
            program.frame,
            inputs,
            files,
        ) {
            return false;
        }
        let Some((text, _)) = inputs.get(&source_path) else {
            return false;
        };
        let Some(range) = decoded_range(&row["member"]) else {
            return false;
        };
        let Some(receiver) = decoded_range(&row["receiver"]) else {
            return false;
        };
        let receiver_text = text.get(receiver.clone());
        let receiver_kind_matches = match proof.kind {
            TypeScriptCompilerPropertyKind::PropertyDeclaration => receiver_text == Some("this"),
            TypeScriptCompilerPropertyKind::InstancePropertyDeclaration => receiver_text
                .is_some_and(|text| {
                    // Retained program rows must satisfy the same shape as wire input.
                    !matches!(text, "this" | "super")
                        && !text.contains('\\')
                        && rootlight_ecmascript::canonical_ecmascript_identifier(text, 256)
                            .is_some_and(|canonical| canonical == text)
                }),
            _ => true,
        };
        if text.get(range.clone()) != Some(proof.name.as_str())
            || !receiver_kind_matches
            || !text
                .get(receiver.end..range.start)
                .is_some_and(|separator| {
                    let separator = separator.trim();
                    separator == "." || (reference_only && separator == "?.")
                })
        {
            return false;
        }
    }
    !applicable.is_empty() && applicable == proof.profiles.iter().map(|p| p.id.as_str()).collect()
}

fn declaration_text_matches(
    declaration: &Value,
    path: &str,
    name: &str,
    computed: bool,
    inputs: &BTreeMap<String, (&str, FileId)>,
) -> bool {
    let Some((text, _)) = inputs.get(path) else {
        return false;
    };
    decoded_range(&declaration["name"])
        .and_then(|span| text.get(span))
        .is_some_and(|written| {
            if computed {
                written
                    .strip_prefix('[')
                    .and_then(|inner| inner.strip_suffix(']'))
                    .is_some_and(|inner| !inner.trim().is_empty())
            } else {
                written == name
            }
        })
}

fn member_set_agreement(
    proof: &TypeScriptCompilerProperty,
    primary: &Value,
    alternatives: &[Value],
    program: &program::Program<'_>,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
) -> bool {
    let mut expected = BTreeMap::from([(proof.declaration_name.span(), None)]);
    expected.extend(proof.alternatives.iter().map(|row| {
        (
            row.declaration_name.span(),
            row.export_site.as_ref().map(SourceRef::span),
        )
    }));
    for selected in std::iter::once(primary).chain(alternatives) {
        let Some(path) = selected["path"].as_str() else {
            return false;
        };
        let Some(name) = physical(&selected["name"], path, inputs, files) else {
            return false;
        };
        if !program.members.contains(&name.file())
            || !program.reads.contains(&name.file())
            || physical(&selected["declaration"], path, inputs, files) != Some(name)
            || !declaration_text_matches(selected, path, &proof.name, false, inputs)
        {
            return false;
        }
        let (terminal, export) = if let Some(binding) = selected.get("export_binding") {
            let Some(provider) = binding["path"].as_str() else {
                return false;
            };
            let Some(terminal) = physical(&binding["name"], provider, inputs, files) else {
                return false;
            };
            if !program.members.contains(&terminal.file())
                || !program.reads.contains(&terminal.file())
            {
                return false;
            }
            (terminal, Some(name))
        } else {
            (name, None)
        };
        if expected.remove(&terminal) != Some(export) {
            return false;
        }
    }
    expected.is_empty()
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
