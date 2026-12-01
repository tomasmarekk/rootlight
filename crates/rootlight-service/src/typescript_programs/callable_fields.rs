//! Materializes assignment-origin Fields from current compiler and native source evidence.

use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptProgramPropertyBinding, TypeScriptProgramPropertyKind,
    TypeScriptProgramPropertyTarget,
};
use rootlight_ir::{
    Confidence, ContainerRef, EntityFlag, EntityVisibility, EvidenceKind, FactRef,
    OccurrenceTarget, RelationEndpoint, SymbolIdentityClaim, new_symbol_identity_claim_envelope,
};

pub(super) const DEFINITION: &str = "typescript.callable_assignment_field.definition";
const RULE: &str = "typescript.callable-assignment-field/1";
pub(super) const OBJECT_DEFINITION: &str = "typescript.object_assignment_field.definition";
const OBJECT_RULE: &str = "typescript.object-assignment-field/1";
const WRITE: &str = "typescript.unproved_member_assign_write.reference";

type SiteKey<'a> = (&'a str, usize, usize);
type Origin<'a> = (
    TypeScriptProgramPropertyKind,
    &'a str,
    &'a TypeScriptProgramPropertyTarget,
);

fn agreed_origins<'a>(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    capture: &'a TypeScriptProgramResult,
    files: &BTreeMap<&str, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<Vec<Origin<'a>>, FirstSliceError> {
    let mut applicable = BTreeMap::<_, usize>::new();
    let mut sites = BTreeMap::<SiteKey<'a>, Vec<&'a TypeScriptProgramPropertyBinding>>::new();
    for program in &capture.programs {
        check_cancellation(cancellation)?;
        for member in &program.source_files {
            *applicable.entry(member.path.as_str()).or_default() += 1;
        }
        if super::property::profile(document, request, capture, program, files, cancellation)?
            .is_none()
        {
            continue;
        }
        for binding in program
            .member_bindings
            .iter()
            .flatten()
            .filter(|binding| binding.kind.assignment_declaration())
        {
            check_cancellation(cancellation)?;
            sites
                .entry((
                    binding.source.as_str(),
                    binding.member.start,
                    binding.member.end,
                ))
                .or_default()
                .push(binding);
        }
    }
    let mut origins = BTreeMap::<SiteKey<'a>, Option<Origin<'a>>>::new();
    for ((source, _, _), bindings) in sites {
        check_cancellation(cancellation)?;
        let Some((first, rest)) = bindings.split_first() else {
            continue;
        };
        if applicable.get(source) != Some(&bindings.len()) || rest.iter().any(|row| row != first) {
            continue;
        }
        let target = &first.target;
        let row = (first.kind, first.name.as_str(), target);
        origins
            .entry((target.path.as_str(), target.name.start, target.name.end))
            .and_modify(|previous| {
                if *previous != Some(row) {
                    *previous = None;
                }
            })
            .or_insert(Some(row));
    }
    Ok(origins.into_values().flatten().collect())
}

struct WrittenField {
    kind: TypeScriptProgramPropertyKind,
    name: String,
    definition: SourceRef,
    assignment: SourceRef,
    owner_name: SourceRef,
}

#[expect(
    clippy::too_many_arguments,
    reason = "immutable source, compiler and output admission are independent"
)]
pub(super) fn project(
    document: &NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    capture: &TypeScriptProgramResult,
    sources: &[RustSourceInput],
    plan: &mut NormalizedIrDocument,
    limits: &IrLimits,
    cancellation: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    if !capture.programs.iter().any(|program| {
        program
            .member_bindings
            .iter()
            .flatten()
            .any(|row| row.kind.assignment_declaration())
    }) {
        return Ok(());
    }
    let files = document
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    let origins = agreed_origins(document, request, capture, &files, cancellation)?;
    if origins.is_empty() {
        return Ok(());
    }
    let scratch = document
        .entities
        .len()
        .checked_mul(96)
        .and_then(|bytes| {
            origins
                .len()
                .checked_mul(8192)
                .and_then(|extra| bytes.checked_add(extra))
        })
        .ok_or(FirstSliceError::Limits)?;
    admission(u64::try_from(scratch).map_err(|_| FirstSliceError::Limits)?)?;
    let snapshots = sources
        .iter()
        .map(|row| (row.snapshot.file(), &row.snapshot))
        .collect::<BTreeMap<_, _>>();
    let mut wanted = BTreeSet::new();
    let mut fields = Vec::new();
    for (kind, name, target) in origins {
        check_cancellation(cancellation)?;
        let Some(file) = target
            .path
            .strip_prefix("/__rootlight_project__/")
            .and_then(|path| files.get(path))
        else {
            continue;
        };
        if file.language != "typescript" {
            continue;
        }
        let (Some(snapshot), Some(owner)) = (snapshots.get(&file.id), target.assignment_owner)
        else {
            continue;
        };
        let Some(definition) =
            super::keys::reference(document, snapshot, target.name, cancellation)?
        else {
            continue;
        };
        let Some(assignment) =
            super::keys::reference(document, snapshot, target.declaration, cancellation)?
        else {
            continue;
        };
        let Some(owner_name) = super::keys::reference(document, snapshot, owner, cancellation)?
        else {
            continue;
        };
        wanted.extend([
            (definition.span(), OccurrenceRole::Write),
            (owner_name.span(), OccurrenceRole::Definition),
        ]);
        fields.push(WrittenField {
            kind,
            name: name.to_owned(),
            definition,
            assignment,
            owner_name,
        });
    }
    let mut witnesses = BTreeMap::new();
    for row in &document.occurrences {
        check_cancellation(cancellation)?;
        let key = (row.source.span(), row.role);
        if wanted.contains(&key) {
            witnesses
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(row));
        }
    }
    let entities = document
        .entities
        .iter()
        .map(|row| (row.id, row))
        .collect::<BTreeMap<_, _>>();
    let native_producers = document
        .provenance
        .iter()
        .filter(|row| {
            row.language == "typescript"
                && matches!(
                    row.producer_kind,
                    ProducerKind::Parser | ProducerKind::Derivation
                )
        })
        .map(|row| row.id)
        .collect::<BTreeSet<_>>();
    let mut selected = BTreeMap::new();
    for field in &fields {
        check_cancellation(cancellation)?;
        let Some(write) = witnesses
            .get(&(field.definition.span(), OccurrenceRole::Write))
            .copied()
            .flatten()
        else {
            continue;
        };
        let Some(owner_site) = witnesses
            .get(&(field.owner_name.span(), OccurrenceRole::Definition))
            .copied()
            .flatten()
        else {
            continue;
        };
        let OccurrenceTarget::Resolved { symbol } = owner_site.target else {
            continue;
        };
        let Some(owner) = entities.get(&symbol).copied() else {
            continue;
        };
        if !matches!(
            owner.kind,
            EntityKind::Function | EntityKind::Constant | EntityKind::Variable
        ) || (field.kind == TypeScriptProgramPropertyKind::ObjectAssignmentDeclaration
            && owner.kind == EntityKind::Function)
            || owner.flags.contains(&EntityFlag::Synthetic)
            || owner.provenance != owner_site.provenance
            || !native_producers.contains(&owner.provenance)
            || !native_producers.contains(&write.provenance)
            || owner_site.source != field.owner_name
            || write.source != field.definition
            || write.syntax_kind != WRITE
            || write.syntactic_text_hash != content_hash(field.name.as_bytes())
            || write.evidence.source.as_ref() != Some(&field.assignment)
            || !matches!(write.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == write.syntactic_text_hash)
        {
            continue;
        }
        selected
            .entry((symbol, field.name.as_str()))
            .and_modify(|previous| *previous = None)
            .or_insert(Some((field, write, owner, owner_site)));
    }
    for row in &document.entities {
        check_cancellation(cancellation)?;
        if row.kind == EntityKind::Field
            && let Some(ContainerRef::Entity(owner)) = row.container
        {
            selected.remove(&(owner, row.canonical_name.as_str()));
        }
    }
    let compiler = plan.provenance.first().ok_or(FirstSliceError::Identity)?.id;
    for (field, write, owner, owner_site) in selected.into_values().flatten() {
        check_cancellation(cancellation)?;
        append(plan, field, write, owner, owner_site, compiler, limits)?;
    }
    Ok(())
}

fn append(
    plan: &mut NormalizedIrDocument,
    field: &WrittenField,
    write: &OccurrenceRecord,
    owner: &EntityRecord,
    owner_site: &OccurrenceRecord,
    compiler: FactId,
    limits: &IrLimits,
) -> Result<(), FirstSliceError> {
    let (definition_kind, rule, producer) =
        if field.kind == TypeScriptProgramPropertyKind::ObjectAssignmentDeclaration {
            (
                OBJECT_DEFINITION,
                OBJECT_RULE,
                "rootlight-typescript-object-assignment-fields",
            )
        } else {
            (DEFINITION, RULE, "rootlight-typescript-callable-fields")
        };
    let mut parents = vec![
        FactRef::Fact(compiler),
        FactRef::Fact(write.provenance),
        FactRef::Fact(owner_site.id),
        FactRef::Entity(owner.id),
    ];
    parents.sort_unstable();
    parents.dedup();
    let mut inputs = vec![field.owner_name.clone(), field.assignment.clone()];
    inputs.sort_unstable();
    append_source_field(
        plan,
        SourceField {
            owner,
            name: &field.name,
            definition: &field.definition,
            assignment: &field.assignment,
            definition_kind,
            rule,
            producer,
            discriminator: rule.as_bytes().to_vec(),
            inputs,
            parents,
        },
        limits,
    )?;
    Ok(())
}

pub(super) struct SourceField<'a> {
    pub owner: &'a EntityRecord,
    pub name: &'a str,
    pub definition: &'a SourceRef,
    pub assignment: &'a SourceRef,
    pub definition_kind: &'static str,
    pub rule: &'static str,
    pub producer: &'static str,
    pub discriminator: Vec<u8>,
    pub inputs: Vec<SourceRef>,
    pub parents: Vec<FactRef>,
}

pub(super) fn append_source_field(
    plan: &mut NormalizedIrDocument,
    field: SourceField<'_>,
    limits: &IrLimits,
) -> Result<Option<SymbolId>, FirstSliceError> {
    let context = first_slice_build_context();
    let SourceField {
        owner,
        name,
        definition,
        assignment,
        definition_kind,
        rule,
        producer,
        discriminator,
        inputs,
        parents,
    } = field;
    let container = Some(ContainerRef::Entity(owner.id));
    let qualified = format!("{}::{}", owner.qualified_name, name);
    if qualified.len() > limits.max_string_bytes {
        return Ok(None);
    }
    let mut claim = SymbolIdentityClaim {
        symbol: SymbolId::from_bytes([0; 20]),
        repository: plan.repository,
        language: "typescript".into(),
        kind: EntityKind::Field,
        container,
        container_identity: owner.id.as_bytes().to_vec(),
        declared_identity: name.to_owned(),
        signature_discriminator: discriminator,
        build_context_discriminator: context.as_bytes().to_vec(),
    };
    claim.symbol = claim.derived_symbol();
    let mut provenance = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: plan.repository,
        generation: plan.generation,
        producer_kind: ProducerKind::Derivation,
        producer: ProducerIdentity::new(producer, "1", context)
            .map_err(|_| FirstSliceError::Identity)?,
        binary_digest: content_hash(rule.as_bytes()),
        frontend_version: None,
        language: "typescript".into(),
        tier: AnalysisTier::TierD,
        build_context: BuildContextIdentity::new(context),
        input_sources: inputs,
        evidence_sources: vec![assignment.clone()],
        derivation_parents: parents,
        rule: Some(rule.to_owned()),
    };
    provenance.id =
        derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
    let evidence = FactEvidence {
        source: Some(assignment.clone()),
        derivation: Vec::new(),
    };
    plan.entities.push(EntityRecord {
        id: claim.symbol,
        repository: plan.repository,
        generation: plan.generation,
        kind: EntityKind::Field,
        language: "typescript".into(),
        tier: AnalysisTier::TierD,
        canonical_name: name.to_owned(),
        display_name: name.to_owned(),
        qualified_name: qualified,
        container,
        visibility: EntityVisibility::Unknown,
        flags: Vec::new(),
        provenance: provenance.id,
        evidence: evidence.clone(),
    });
    plan.extensions.push(
        new_symbol_identity_claim_envelope(
            &claim,
            plan.generation,
            provenance.id,
            assignment.clone(),
        )
        .map_err(|_| FirstSliceError::Identity)?,
    );
    let confidence = Confidence::new(1000).map_err(|_| FirstSliceError::Identity)?;
    let mut definition = OccurrenceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: plan.repository,
        generation: plan.generation,
        file: definition.span().file(),
        role: OccurrenceRole::Definition,
        enclosing: Some(owner.id),
        target: OccurrenceTarget::Resolved {
            symbol: claim.symbol,
        },
        syntactic_text_hash: content_hash(name.as_bytes()),
        syntax_kind: definition_kind.into(),
        source: definition.clone(),
        provenance: provenance.id,
        confidence,
        evidence: evidence.clone(),
    };
    definition.id = rootlight_ir::derive_occurrence_record_id(&definition)
        .map_err(|_| FirstSliceError::Identity)?;
    for (subject, predicate, object) in [
        (
            RelationEndpoint::Entity(owner.id),
            RelationPredicate::Contains,
            RelationEndpoint::Entity(claim.symbol),
        ),
        (
            RelationEndpoint::Entity(owner.id),
            RelationPredicate::Declares,
            RelationEndpoint::Entity(claim.symbol),
        ),
        (
            RelationEndpoint::Entity(claim.symbol),
            RelationPredicate::DefinesAt,
            RelationEndpoint::Occurrence(definition.id),
        ),
    ] {
        let mut relation = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: plan.repository,
            generation: plan.generation,
            subject,
            predicate,
            object,
            confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: provenance.id,
            evidence: evidence.clone(),
        };
        relation.id =
            derive_relation_record_id(&relation).map_err(|_| FirstSliceError::Identity)?;
        plan.relations.push(relation);
    }
    plan.occurrences.push(definition);
    plan.provenance.push(provenance);
    Ok(Some(claim.symbol))
}
