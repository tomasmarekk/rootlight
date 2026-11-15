//! Joins compiler-library key witnesses to existing source-owned object Fields.
//! External declarations remain authenticated library spans, never repository
//! Entities; selected-profile agreement does not claim a runtime Symbol value.

use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptCapturedProgram, TypeScriptProgramLibraryKey, TypeScriptProgramLibraryKeyTarget,
    TypeScriptProgramLookupOperation, TypeScriptProgramLookupOutcome, TypeScriptProgramRange,
    TypeScriptProgramResult,
};
use rootlight_ids::SymbolId;
use rootlight_ir::{
    ContainerRef, EntityFlag, ExtensionEnvelope, FactDomain, FactRef, IrDocumentUsage,
    IrDocumentUsageError, OccurrenceRecord, OccurrenceRole, OccurrenceTarget, RelationEndpoint,
    RelationPredicate, RelationRecord, SkippedRegionReason, TypeScriptCompilerLibraryKey,
    TypeScriptCompilerLibraryKeyProfile, TypeScriptCompilerLibrarySpan,
    decode_symbol_identity_claim_envelope, new_typescript_compiler_library_key_envelope,
    typescript_compiler_module_inventory,
};

const PROJECT: &str = "/__rootlight_project__/";
const TOOL: &str = "/__rootlight_tool__/";
const MAX_PROOFS: usize = 4096;
const DEFINITION: &str = "typescript.source_object_computed_field.definition";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";

pub(super) struct NativeIndex<'a> {
    entities: BTreeMap<SymbolId, &'a EntityRecord>,
    definitions: BTreeMap<SymbolId, Option<&'a OccurrenceRecord>>,
    claims: BTreeMap<SymbolId, Option<&'a ExtensionEnvelope>>,
    contains: BTreeMap<SymbolId, Option<&'a RelationRecord>>,
    provenance: BTreeMap<rootlight_ids::FactId, &'a ProvenanceRecord>,
    variables: BTreeMap<SourceSpan, Option<&'a EntityRecord>>,
    references: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
}

impl<'a> NativeIndex<'a> {
    pub(super) fn new(
        document: &'a NormalizedIrDocument,
        cancellation: &Cancellation,
        include_bindings: bool,
    ) -> Result<Self, FirstSliceError> {
        let mut index = Self {
            entities: BTreeMap::new(),
            definitions: BTreeMap::new(),
            claims: BTreeMap::new(),
            contains: BTreeMap::new(),
            provenance: BTreeMap::new(),
            variables: BTreeMap::new(),
            references: BTreeMap::new(),
        };
        for entity in &document.entities {
            check_cancellation(cancellation)?;
            index.entities.insert(entity.id, entity);
            if include_bindings
                && entity.language == "typescript"
                && entity.kind == EntityKind::Variable
                && let Some(full) = &entity.evidence.source
            {
                index
                    .variables
                    .entry(full.span())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(entity));
            }
        }
        for site in &document.occurrences {
            check_cancellation(cancellation)?;
            if include_bindings && site.role == OccurrenceRole::Reference {
                index
                    .references
                    .entry(site.source.span())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(site));
            }
            if site.role == OccurrenceRole::Definition
                && let OccurrenceTarget::Resolved { symbol } = site.target
            {
                index
                    .definitions
                    .entry(symbol)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(site));
            }
        }
        for claim in &document.extensions {
            check_cancellation(cancellation)?;
            if claim.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && let [FactRef::Entity(symbol)] = claim.evidence.derivation.as_slice()
            {
                index
                    .claims
                    .entry(*symbol)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(claim));
            }
        }
        for edge in &document.relations {
            check_cancellation(cancellation)?;
            if edge.predicate == RelationPredicate::Contains
                && let RelationEndpoint::Entity(symbol) = edge.object
            {
                index
                    .contains
                    .entry(symbol)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(edge));
            }
        }
        for provenance in &document.provenance {
            check_cancellation(cancellation)?;
            index.provenance.insert(provenance.id, provenance);
        }
        Ok(index)
    }

    fn definition(&self, entity: &EntityRecord) -> Option<&'a OccurrenceRecord> {
        let definition = self.definitions.get(&entity.id).copied().flatten()?;
        let full = entity.evidence.source.as_ref()?;
        let claim = self.claims.get(&entity.id).copied().flatten()?;
        let decoded = decode_symbol_identity_claim_envelope(claim).ok()?;
        let provenance = self.provenance.get(&entity.provenance).copied()?;
        (definition.repository == entity.repository
            && definition.generation == entity.generation
            && definition.provenance == entity.provenance
            && definition.evidence.source.as_ref() == Some(full)
            && definition.source.repository() == entity.repository
            && definition.source.generation() == entity.generation
            && definition.source.content_hash() == full.content_hash()
            && super::keys::contains(full.span(), definition.source.span())
            && claim.repository == entity.repository
            && claim.generation == entity.generation
            && claim.provenance == entity.provenance
            && claim.evidence.source.as_ref() == Some(full)
            && decoded.symbol == entity.id
            && decoded.repository == entity.repository
            && decoded.kind == entity.kind
            && decoded.language == entity.language
            && decoded.container == entity.container
            && decoded.declared_identity == entity.canonical_name
            && provenance.producer_kind == ProducerKind::Parser
            && provenance.tier == AnalysisTier::TierD
            && entity.tier == AnalysisTier::TierD
            && provenance.language == "typescript"
            && provenance.repository == entity.repository
            && provenance.generation == entity.generation
            && provenance.input_sources.iter().any(|input| {
                input.repository() == full.repository()
                    && input.generation() == full.generation()
                    && input.content_hash() == full.content_hash()
                    && super::keys::contains(input.span(), full.span())
            }))
        .then_some(definition)
    }

    pub(super) fn field(&self, field: &EntityRecord) -> Option<&'a OccurrenceRecord> {
        let definition = self.definition(field)?;
        let Some(ContainerRef::Entity(owner)) = field.container else {
            return None;
        };
        let root = self.entities.get(&owner).copied()?;
        let root_definition = self.definition(root)?;
        let Some(ContainerRef::File(file)) = root.container else {
            return None;
        };
        let full = field.evidence.source.as_ref()?;
        let root_full = root.evidence.source.as_ref()?;
        let edge = self.contains.get(&field.id).copied().flatten()?;
        let root_edge = self.contains.get(&root.id).copied().flatten()?;
        (field.language == "typescript"
            && field.kind == EntityKind::Field
            && field.flags == [EntityFlag::Synthetic]
            && field.canonical_name == "<computed-property>"
            && definition.syntax_kind == DEFINITION
            && definition.enclosing == Some(owner)
            && definition.source.span() != full.span()
            && definition.source.span().start_byte() == full.span().start_byte()
            && definition.syntactic_text_hash == content_hash(field.display_name.as_bytes())
            && root.kind == EntityKind::Struct
            && root.language == "typescript"
            && root.flags == [EntityFlag::Synthetic]
            && root.canonical_name == "<object-literal>"
            && root_definition.syntax_kind == "typescript.source_object_shape.definition"
            && root_definition.source == *root_full
            && root_definition.enclosing.is_none()
            && file == full.span().file()
            && super::keys::contains(root_full.span(), full.span())
            && edge.subject == RelationEndpoint::Entity(owner)
            && edge.evidence.source.as_ref() == Some(full)
            && edge.provenance == field.provenance
            && root_edge.subject == RelationEndpoint::File(file)
            && root_edge.evidence.source.as_ref() == Some(root_full)
            && root_edge.provenance == root.provenance)
            .then_some(definition)
    }

    pub(super) fn variable(
        &self,
        declaration: &SourceRef,
        name: &SourceRef,
        spelling: &str,
    ) -> Option<(&'a EntityRecord, &'a OccurrenceRecord)> {
        let variable = self.variables.get(&declaration.span()).copied().flatten()?;
        let definition = self.definition(variable)?;
        let enclosing = match variable.container {
            Some(ContainerRef::Entity(symbol)) if self.entities.contains_key(&symbol) => {
                Some(symbol)
            }
            Some(ContainerRef::File(file)) if file == declaration.span().file() => None,
            _ => return None,
        };
        (variable.evidence.source.as_ref() == Some(declaration)
            && variable.canonical_name == spelling
            && !variable.flags.contains(&EntityFlag::Synthetic)
            && definition.source == *name
            && definition.syntax_kind == "typescript.identifier.definition"
            && definition.syntactic_text_hash == content_hash(spelling.as_bytes())
            && definition.enclosing == enclosing)
            .then_some((variable, definition))
    }

    pub(super) fn reference(&self, source: &SourceRef) -> Option<&'a OccurrenceRecord> {
        let reference = self.references.get(&source.span()).copied().flatten()?;
        let provenance = self.provenance.get(&reference.provenance).copied()?;
        (reference.repository == source.repository()
            && reference.generation == source.generation()
            && reference.source == *source
            && reference.evidence.source.as_ref() == Some(source)
            && reference.syntax_kind == "typescript.identifier.reference"
            && provenance.producer_kind == ProducerKind::Parser
            && provenance.tier == AnalysisTier::TierD
            && provenance.language == "typescript"
            && provenance.repository == source.repository()
            && provenance.generation == source.generation()
            && provenance.input_sources.iter().any(|input| {
                input.repository() == source.repository()
                    && input.generation() == source.generation()
                    && input.content_hash() == source.content_hash()
                    && super::keys::contains(input.span(), source.span())
            }))
        .then_some(reference)
    }
}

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
            .library_keys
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
            let Some(rows) = program.library_keys.as_ref() else {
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
        let envelope = new_typescript_compiler_library_key_envelope(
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

fn candidate(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    snapshot: &SourceSnapshot,
    field: &EntityRecord,
    definition: &OccurrenceRecord,
    row: &TypeScriptProgramLibraryKey,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerLibraryKey>, FirstSliceError> {
    let mut physical = Vec::new();
    for range in [row.bracketed_name, row.receiver, row.member] {
        let Some(source) = super::keys::reference(document, snapshot, range, cancellation)? else {
            return Ok(None);
        };
        physical.push(source.span());
    }
    if physical[0] != definition.source.span() {
        return Ok(None);
    }
    let Some(receiver) = library_target(request, &row.receiver_target)? else {
        return Ok(None);
    };
    let Some(target) = library_target(request, &row.target)? else {
        return Ok(None);
    };
    Ok(Some(TypeScriptCompilerLibraryKey {
        field: field.id,
        bracketed_name: physical[0],
        receiver: physical[1],
        member: physical[2],
        name: row.name.clone(),
        receiver_declaration: receiver[0].clone(),
        receiver_name: receiver[1].clone(),
        receiver_type: receiver[2].clone(),
        declaration: target[0].clone(),
        declaration_name: target[1].clone(),
        unique_symbol_annotation: target[2].clone(),
        inventory: ContentHash::from_bytes([0; 32]),
        context: ContentHash::from_bytes([0; 32]),
        bundle: ContentHash::from_bytes([0; 32]),
        profiles: Vec::new(),
    }))
}

pub(super) fn library_target(
    request: &TypeScriptProgramRequest,
    target: &TypeScriptProgramLibraryKeyTarget,
) -> Result<Option<[TypeScriptCompilerLibrarySpan; 3]>, FirstSliceError> {
    let Some(path) = target.path.strip_prefix(TOOL) else {
        return Ok(None);
    };
    let mut matching = request
        .libraries
        .iter()
        .filter(|library| library.path == path);
    let Some(library) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Ok(None);
    }
    let Ok(hash) = library.content_hash.parse::<ContentHash>() else {
        return Ok(None);
    };
    let span = |range: TypeScriptProgramRange| -> Result<Option<TypeScriptCompilerLibrarySpan>, FirstSliceError> {
        if range.start >= range.end || library.text.get(range.start..range.end).is_none() {
            return Ok(None);
        }
        Ok(Some(TypeScriptCompilerLibrarySpan {
            path: target.path.clone(),
            content_hash: hash,
            start: u64::try_from(range.start).map_err(|_| FirstSliceError::Limits)?,
            end: u64::try_from(range.end).map_err(|_| FirstSliceError::Limits)?,
        }))
    };
    let (Some(declaration), Some(name), Some(annotation)) = (
        span(target.declaration)?,
        span(target.name)?,
        span(target.annotation)?,
    ) else {
        return Ok(None);
    };
    Ok(Some([declaration, name, annotation]))
}

pub(super) fn profile(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
    program: &TypeScriptCapturedProgram,
    files: &BTreeMap<&str, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptCompilerLibraryKeyProfile>, FirstSliceError> {
    check_cancellation(cancellation)?;
    if !request
        .profiles
        .iter()
        .any(|selected| selected.id == program.id && selected.config_path == program.config_path)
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
    let Some(configuration) = program
        .configuration_lookup_end
        .and_then(|end| result.lookups.get(program.lookup_start..end))
    else {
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
    Ok(Some(TypeScriptCompilerLibraryKeyProfile {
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
