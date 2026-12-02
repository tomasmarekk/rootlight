//! Selects authored prototype slots along the validated default-constructor route.

use super::super::callable_fields::{SourceField, append_source_field};
use super::*;
use rootlight_adapter_treesitter::{TypeScriptNestedMemberWrite, TypeScriptValueSyntax};
use rootlight_adapters::typescript_program::{
    TypeScriptProgramDefaultFunctionRoute, TypeScriptProgramDefaultFunctionSite,
};
use rootlight_ir::CoverageStatus;

pub(super) struct SourceSlot {
    pub constructor: SourceRef,
    pub access: SourceRef,
    pub member: SourceRef,
    pub invocation: Option<SourceRef>,
    pub lexical_receiver: Option<(SourceRef, FactId)>,
    pub writes: Vec<WrittenOrigin>,
}

pub(super) struct WrittenOrigin {
    pub file: SourceRef,
    pub receiver: SourceRef,
    pub qualifier: SourceRef,
    pub name: SourceRef,
    pub assignment: SourceRef,
    pub value: SourceRef,
    pub callable: Option<SourceRef>,
}

pub(super) fn unanimous_sites<'a>(
    result: &'a TypeScriptProgramResult,
    cancel: &Cancellation,
) -> Result<BTreeSet<(&'a str, usize)>, FirstSliceError> {
    let mut applicable = BTreeMap::<_, usize>::new();
    let mut sites = BTreeMap::<_, Vec<_>>::new();
    for program in &result.programs {
        check_cancellation(cancel)?;
        for source in &program.source_files {
            *applicable.entry(source.path.as_str()).or_default() += 1;
        }
        let Some(section) = &program.default_function_constructions else {
            continue;
        };
        for site in &section.sites {
            check_cancellation(cancel)?;
            let route = section
                .routes
                .get(site.route)
                .ok_or(FirstSliceError::Identity)?;
            sites
                .entry((site.source.as_str(), site.callee.start))
                .or_default()
                .push((site, route));
        }
    }
    let mut accepted = BTreeSet::new();
    for ((source, start), rows) in sites {
        check_cancellation(cancel)?;
        let Some(((first_site, first_route), rest)) = rows.split_first() else {
            continue;
        };
        if applicable.get(source) == Some(&rows.len())
            && rest.iter().all(|(site, route)| {
                site.construction == first_site.construction
                    && site.callee == first_site.callee
                    && site.import == first_site.import
                    && route == first_route
            })
        {
            accepted.insert((source, start));
        }
    }
    Ok(accepted)
}

pub(super) struct LocalConstruction<'a> {
    pub site: &'a TypeScriptProgramDefaultFunctionSite,
    pub route: &'a TypeScriptProgramDefaultFunctionRoute,
    pub binding: SourceRef,
}

#[derive(Default)]
pub(super) struct Syntax {
    tree: BTreeMap<FileId, Option<TypeScriptValueSyntax>>,
    writes: BTreeMap<FileId, Option<Vec<TypeScriptNestedMemberWrite>>>,
}

pub(super) fn from_span(source: &Source<'_>, span: SourceSpan) -> Option<SourceRef> {
    if source.offsets.is_some() || span.file() != source.snapshot.file() {
        return None;
    }
    source.reference(TypeScriptProgramRange {
        start: usize::try_from(span.start_byte()).ok()?,
        end: usize::try_from(span.end_byte()).ok()?,
    })
}

fn text<'a>(source: &'a Source<'_>, span: SourceSpan) -> Option<&'a str> {
    let source_ref = from_span(source, span)?;
    source.text.get(
        usize::try_from(source_ref.span().start_byte()).ok()?
            ..usize::try_from(source_ref.span().end_byte()).ok()?,
    )
}

impl Syntax {
    pub(super) fn tree(
        &mut self,
        source: &Source<'_>,
        routes: &TypeScriptProjectRoutes<'_>,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<&TypeScriptValueSyntax>, FirstSliceError> {
        let file = source.snapshot.file();
        if let std::collections::btree_map::Entry::Vacant(entry) = self.tree.entry(file) {
            let parsed = if source.offsets.is_none()
                && let Some((digest, routes)) = routes.get(&file)
                && *digest == source.snapshot.content_hash()
            {
                routes
                    .value_syntax(
                        source.snapshot.content(),
                        source.snapshot.path().as_str().ends_with(".tsx"),
                        work,
                        cancellation,
                    )
                    .map_err(|_| {
                        current_cancellation(cancellation).unwrap_or(FirstSliceError::Adapter)
                    })?
            } else {
                None
            };
            entry.insert(parsed);
        }
        Ok(self.tree.get(&file).and_then(Option::as_ref))
    }

    fn writes(
        &mut self,
        source: &Source<'_>,
        routes: &TypeScriptProjectRoutes<'_>,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<&[TypeScriptNestedMemberWrite]>, FirstSliceError> {
        let file = source.snapshot.file();
        if !self.writes.contains_key(&file) {
            let writes = self
                .tree(source, routes, work, cancellation)?
                .map(|syntax| syntax.top_level_nested_member_writes(work, cancellation))
                .transpose()
                .map_err(|_| {
                    current_cancellation(cancellation).unwrap_or(FirstSliceError::Adapter)
                })?
                .flatten();
            self.writes.insert(file, writes);
        }
        Ok(self.writes.get(&file).and_then(Option::as_deref))
    }

    pub(super) fn slot(
        &mut self,
        site: &TypeScriptProgramDefaultFunctionSite,
        route: &TypeScriptProgramDefaultFunctionRoute,
        sources: &BTreeMap<&str, Source<'_>>,
        routes: &TypeScriptProjectRoutes<'_>,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSlot>, FirstSliceError> {
        let get = |path: &str| {
            path.strip_prefix(PROJECT)
                .and_then(|path| sources.get(path))
        };
        let Some(consumer) = get(&site.source) else {
            return Ok(None);
        };
        let Some(construction) = consumer.reference(site.construction) else {
            return Ok(None);
        };
        self.receiver_slot(
            site,
            route,
            sources,
            routes,
            construction.span(),
            None,
            work,
            cancellation,
        )
    }

    pub(super) fn binding(
        &mut self,
        site: &TypeScriptProgramDefaultFunctionSite,
        sources: &BTreeMap<&str, Source<'_>>,
        routes: &TypeScriptProjectRoutes<'_>,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceRef>, FirstSliceError> {
        let Some(source) = site
            .source
            .strip_prefix(PROJECT)
            .and_then(|path| sources.get(path))
        else {
            return Ok(None);
        };
        let Some(construction) = source.reference(site.construction) else {
            return Ok(None);
        };
        Ok(self
            .tree(source, routes, work, cancellation)?
            .and_then(|syntax| syntax.construction_binding(construction.span()))
            .and_then(|binding| from_span(source, binding)))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the receiver geometry and compiler route are independent witnesses"
    )]
    fn receiver_slot(
        &mut self,
        site: &TypeScriptProgramDefaultFunctionSite,
        route: &TypeScriptProgramDefaultFunctionRoute,
        sources: &BTreeMap<&str, Source<'_>>,
        routes: &TypeScriptProjectRoutes<'_>,
        receiver: SourceSpan,
        lexical_receiver: Option<(SourceRef, FactId)>,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSlot>, FirstSliceError> {
        let get = |path: &str| {
            path.strip_prefix(PROJECT)
                .and_then(|path| sources.get(path))
        };
        let Some(consumer) = get(&site.source) else {
            return Ok(None);
        };
        let Some(syntax) = self.tree(consumer, routes, work, cancellation)? else {
            return Ok(None);
        };
        let Some((access_span, name_span)) = syntax.property_access(receiver) else {
            return Ok(None);
        };
        let invocation = syntax
            .direct_member_invocation(access_span)
            .and_then(|span| from_span(consumer, span));
        let (Some(member), Some(name)) =
            (from_span(consumer, name_span), text(consumer, name_span))
        else {
            return Ok(None);
        };
        let mut writes = Vec::new();
        // Dependencies initialize before the importing module for this authored route.
        for hop in route.hops.iter().rev() {
            check_cancellation(cancellation)?;
            let Some(source) = get(&hop.path) else {
                return Ok(None);
            };
            let Some(inventory) = self.writes(source, routes, work, cancellation)? else {
                return Ok(None);
            };
            for row in inventory {
                check_cancellation(cancellation)?;
                if text(source, row.receiver) != Some(hop.name.as_str())
                    || text(source, row.qualifier) != Some("prototype")
                    || text(source, row.name) != Some(name)
                {
                    continue;
                }
                let (Some(receiver), Some(qualifier), Some(name), Some(assignment), Some(value)) = (
                    from_span(source, row.receiver),
                    from_span(source, row.qualifier),
                    from_span(source, row.name),
                    from_span(source, row.assignment),
                    from_span(source, row.value),
                ) else {
                    return Ok(None);
                };
                let callable = row.callable.and_then(|span| from_span(source, span));
                writes.push(WrittenOrigin {
                    file: source.full.clone(),
                    receiver,
                    qualifier,
                    name,
                    assignment,
                    value,
                    callable,
                });
            }
        }
        let (Some(constructor), Some(access)) = (
            consumer.reference(site.callee),
            from_span(consumer, access_span),
        ) else {
            return Ok(None);
        };
        Ok((!writes.is_empty()).then_some(SourceSlot {
            constructor,
            access,
            member,
            invocation,
            lexical_receiver,
            writes,
        }))
    }
}

pub(super) fn local_slots(
    document: &NormalizedIrDocument,
    syntax: &mut Syntax,
    candidates: Vec<LocalConstruction<'_>>,
    sources: &BTreeMap<&str, Source<'_>>,
    routes: &TypeScriptProjectRoutes<'_>,
    work: &mut usize,
    cancel: &Cancellation,
) -> Result<Vec<SourceSlot>, FirstSliceError> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let wanted = candidates
        .iter()
        .map(|candidate| candidate.binding.span())
        .collect::<BTreeSet<_>>();
    let mut definitions = BTreeMap::new();
    for site in &document.occurrences {
        check_cancellation(cancel)?;
        if site.role == OccurrenceRole::Definition
            && wanted.contains(&site.source.span())
            && let OccurrenceTarget::Resolved { symbol } = site.target
        {
            insert(&mut definitions, site.source.span(), (symbol, &site.source));
        }
    }
    let selected = definitions
        .values()
        .flatten()
        .map(|(symbol, _)| *symbol)
        .collect::<BTreeSet<_>>();
    let local = document
        .entities
        .iter()
        .filter(|entity| {
            selected.contains(&entity.id)
                && entity.language == "typescript"
                && matches!(entity.kind, EntityKind::Variable | EntityKind::Constant)
                && !entity.flags.contains(&EntityFlag::Synthetic)
        })
        .map(|entity| entity.id)
        .collect::<BTreeSet<_>>();
    let mut reads = BTreeMap::<SymbolId, Vec<_>>::new();
    for site in &document.occurrences {
        check_cancellation(cancel)?;
        if site.role == OccurrenceRole::Read
            && let OccurrenceTarget::Resolved { symbol } = site.target
            && local.contains(&symbol)
        {
            reads.entry(symbol).or_default().push(site);
        }
    }
    let mut output = Vec::new();
    for request in candidates {
        check_cancellation(cancel)?;
        let Some((symbol, name)) = definitions.get(&request.binding.span()).copied().flatten()
        else {
            continue;
        };
        if *name != request.binding {
            continue;
        }
        for site in reads.get(&symbol).into_iter().flatten() {
            check_cancellation(cancel)?;
            if site.file == request.binding.span().file()
                && site.source.content_hash() == request.binding.content_hash()
                && let Some(slot) = syntax.receiver_slot(
                    request.site,
                    request.route,
                    sources,
                    routes,
                    site.source.span(),
                    Some((site.source.clone(), site.id)),
                    work,
                    cancel,
                )?
            {
                output.push(slot);
            }
        }
    }
    Ok(output)
}

const FIELD_RULE: &str = "typescript.written-prototype-field/1";
const REFERENCE_RULE: &str = "typescript.configured-construction-prototype-reference/1";
const INVOCATION_RULE: &str = "typescript.configured-construction-prototype-call-candidate/1";
const INVOCATION: &str = "typescript.member_call.call";
const PRODUCER: &str = "rootlight-typescript-prototype-fields";
const CONSTRUCTION_RULE: &str = "typescript.compiler-default-function-construction/1";
const MEMBER: &str = "typescript.member_name.reference";
const WRITE: &str = "typescript.unproved_member_assign_write.reference";

type Sites<'a> = BTreeMap<(SourceSpan, OccurrenceRole), Option<&'a OccurrenceRecord>>;

fn singleton<'a>(
    sites: &Sites<'a>,
    key: &(SourceSpan, OccurrenceRole),
) -> Option<&'a OccurrenceRecord> {
    sites.get(key).copied().flatten()
}

fn construction<'a>(
    sites: &Sites<'a>,
    producers: &BTreeMap<FactId, &'a ProvenanceRecord>,
    slot: &SourceSlot,
    compiler: FactId,
) -> Option<(&'a OccurrenceRecord, SymbolId, &'a ProvenanceRecord)> {
    let site = singleton(sites, &(slot.constructor.span(), OccurrenceRole::CallSite))?;
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        return None;
    };
    let proof = *producers.get(&site.provenance)?;
    (site.source == slot.constructor
        && site.syntax_kind == "typescript.configured_constructor.call"
        && proof.producer_kind == ProducerKind::Rule
        && proof.producer.name() == "rootlight-typescript-constructors"
        && proof.rule.as_deref() == Some(CONSTRUCTION_RULE)
        && proof.derivation_parents.contains(&FactRef::Fact(compiler))
        && proof.derivation_parents.contains(&FactRef::Entity(symbol)))
    .then_some((site, symbol, proof))
}

pub(super) fn native_site<'a>(
    sites: &Sites<'a>,
    source: &SourceRef,
    role: OccurrenceRole,
    syntax: &str,
) -> Option<&'a OccurrenceRecord> {
    let site = singleton(sites, &(source.span(), role))?;
    (site.source == *source
        && site.syntax_kind == syntax
        && site.evidence.derivation.is_empty()
        && matches!(site.target, OccurrenceTarget::Unresolved { text_hash }
            if text_hash == site.syntactic_text_hash))
    .then_some(site)
}

pub(super) fn replace_site(
    added: &mut NormalizedIrDocument,
    removed: &mut NormalizedIrDocument,
    previous: &OccurrenceRecord,
    symbols: &[SymbolId],
    provenance: FactId,
    predicate: RelationPredicate,
    completeness: CoverageStatus,
) -> Result<(), FirstSliceError> {
    let mut site = previous.clone();
    let candidate = completeness == CoverageStatus::Unknown;
    site.target = match symbols {
        [symbol] if !candidate => OccurrenceTarget::Resolved { symbol: *symbol },
        _ => OccurrenceTarget::Candidates {
            symbols: symbols.to_vec(),
            total_count: u64::try_from(symbols.len()).map_err(|_| FirstSliceError::Limits)?,
            completeness,
        },
    };
    site.provenance = provenance;
    site.confidence = rootlight_ir::Confidence::new(if candidate { 650 } else { 1000 })
        .map_err(|_| FirstSliceError::Identity)?;
    site.id = derive_occurrence_record_id(&site).map_err(|_| FirstSliceError::Identity)?;
    for &symbol in symbols {
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: site.repository,
            generation: site.generation,
            subject: RelationEndpoint::Occurrence(site.id),
            predicate,
            object: RelationEndpoint::Entity(symbol),
            confidence: site.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance,
            evidence: site.evidence.clone(),
        };
        edge.id = derive_relation_record_id(&edge).map_err(|_| FirstSliceError::Identity)?;
        added.relations.push(edge);
    }
    removed.occurrences.push(previous.clone());
    added.occurrences.push(site);
    Ok(())
}

pub(super) fn project(
    document: &mut NormalizedIrDocument,
    sources: &BTreeMap<&str, Source<'_>>,
    slots: Vec<SourceSlot>,
    compiler: FactId,
    limits: &IrLimits,
    cancel: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    if slots.is_empty() {
        return Ok(());
    }
    let mut wanted = BTreeSet::new();
    let mut wanted_callables = BTreeSet::new();
    let mut invocation_operands = BTreeMap::new();
    for slot in &slots {
        check_cancellation(cancel)?;
        wanted.insert((slot.constructor.span(), OccurrenceRole::CallSite));
        wanted.insert((slot.member.span(), OccurrenceRole::Reference));
        if let (Some(call), Some(origin)) = (&slot.invocation, slot.writes.last())
            && let Some(callable) = &origin.callable
        {
            wanted.insert((slot.access.span(), OccurrenceRole::CallSite));
            invocation_operands.insert(call.span(), slot.access.span());
            wanted_callables.insert(callable.span());
        }
        for write in &slot.writes {
            wanted.insert((write.receiver.span(), OccurrenceRole::Read));
            wanted.insert((write.name.span(), OccurrenceRole::Write));
            wanted.insert((write.name.span(), OccurrenceRole::Reference));
            wanted.insert((write.name.span(), OccurrenceRole::Definition));
        }
    }
    let scratch = wanted
        .len()
        .checked_mul(384)
        .and_then(|bytes| bytes.checked_add(document.entities.len().checked_mul(96)?))
        .ok_or(FirstSliceError::Limits)?;
    admission(u64::try_from(scratch).map_err(|_| FirstSliceError::Limits)?)?;
    let mut sites = BTreeMap::new();
    for site in &document.occurrences {
        check_cancellation(cancel)?;
        let key = (site.source.span(), site.role);
        if wanted.contains(&key) {
            insert(&mut sites, key, site);
        }
    }
    let entities: BTreeMap<_, _> = document
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect();
    let mut callables = BTreeMap::new();
    for entity in &document.entities {
        check_cancellation(cancel)?;
        if entity.kind == EntityKind::Closure
            && entity.language == "typescript"
            && let Some(source) = &entity.evidence.source
            && wanted_callables.contains(&source.span())
        {
            insert(&mut callables, source.span(), entity);
        }
    }
    let candidate_sites = sites
        .iter()
        .filter_map(|((span, role), site)| {
            (*role == OccurrenceRole::CallSite).then_some((site.as_ref()?.id, *span))
        })
        .collect::<BTreeMap<_, _>>();
    let mut occupied = BTreeSet::new();
    if !candidate_sites.is_empty() {
        for relation in &document.relations {
            check_cancellation(cancel)?;
            if !matches!(
                relation.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            ) {
                continue;
            }
            if let RelationEndpoint::Occurrence(site) = relation.subject
                && let Some(span) = candidate_sites.get(&site)
            {
                occupied.insert(*span);
            }
            if let Some(source) = &relation.evidence.source {
                if wanted.contains(&(source.span(), OccurrenceRole::CallSite)) {
                    occupied.insert(source.span());
                }
                occupied.extend(invocation_operands.get(&source.span()).copied());
            }
        }
    }
    let producers: BTreeMap<_, _> = document
        .provenance
        .iter()
        .map(|row| (row.id, row))
        .collect();
    let by_id: BTreeMap<_, _> = sources
        .values()
        .map(|source| (source.snapshot.file(), source))
        .collect();
    let mut write_owners = BTreeMap::<SourceSpan, Option<SymbolId>>::new();
    for slot in &slots {
        check_cancellation(cancel)?;
        if let Some((_, owner, _)) = construction(&sites, &producers, slot, compiler) {
            for origin in &slot.writes {
                write_owners
                    .entry(origin.name.span())
                    .and_modify(|previous| {
                        if *previous != Some(owner) {
                            *previous = None;
                        }
                    })
                    .or_insert(Some(owner));
            }
        }
    }
    let mut fields = BTreeMap::<(SymbolId, SourceSpan), SymbolId>::new();
    let mut added = NormalizedIrDocument::empty(document.repository, document.generation);
    let mut removed = NormalizedIrDocument::empty(document.repository, document.generation);
    added.version = document.version;
    removed.version = document.version;
    let mut admitted_calls = NormalizedIrDocument::empty(document.repository, document.generation);
    let mut replaced_calls = NormalizedIrDocument::empty(document.repository, document.generation);
    admitted_calls.version = document.version;
    replaced_calls.version = document.version;
    for slot in slots {
        check_cancellation(cancel)?;
        let Some((constructor, symbol, proof)) = construction(&sites, &producers, &slot, compiler)
        else {
            continue;
        };
        let (Some(owner), Some(reference)) = (
            entities.get(&symbol).copied(),
            native_site(&sites, &slot.member, OccurrenceRole::Reference, MEMBER),
        ) else {
            continue;
        };
        if owner.kind != EntityKind::Function
            || slot.writes.len() > rootlight_ir::MAX_TYPESCRIPT_MEMBER_DECLARATIONS
            || slot
                .writes
                .iter()
                .map(|write| write.file.span().file())
                .collect::<BTreeSet<_>>()
                .len()
                != slot.writes.len()
        {
            continue;
        }
        let Some(source) = by_id.get(&slot.member.span().file()) else {
            continue;
        };
        let Some(name) = text(source, slot.member.span()) else {
            continue;
        };
        if reference.syntactic_text_hash != content_hash(name.as_bytes())
            || owner
                .qualified_name
                .len()
                .saturating_add(name.len())
                .saturating_add(2)
                > limits.max_string_bytes
        {
            continue;
        }
        let origins = slot
            .writes
            .iter()
            .map(|origin| {
                let lhs = native_site(&sites, &origin.name, OccurrenceRole::Write, WRITE)?;
                let named = native_site(&sites, &origin.name, OccurrenceRole::Reference, MEMBER)?;
                let receiver = singleton(&sites, &(origin.receiver.span(), OccurrenceRole::Read))?;
                let OccurrenceTarget::Resolved { symbol: local } = receiver.target else {
                    return None;
                };
                let entity = entities.get(&local)?;
                (write_owners.get(&origin.name.span()) == Some(&Some(symbol))
                    && proof.input_sources.contains(&origin.file)
                    && lhs.evidence.source.as_ref() == Some(&origin.assignment)
                    && lhs.syntactic_text_hash == reference.syntactic_text_hash
                    && named.syntactic_text_hash == reference.syntactic_text_hash
                    && matches!(entity.kind, EntityKind::Import | EntityKind::Function)
                    && (entity.kind != EntityKind::Function || entity.id == owner.id)
                    && receiver.source == origin.receiver
                    && !sites.contains_key(&(origin.name.span(), OccurrenceRole::Definition)))
                .then_some((origin, lhs, named, receiver))
            })
            .collect::<Option<Vec<_>>>();
        let Some(origins) = origins else {
            continue;
        };
        let mut symbols = Vec::new();
        let mut evidence = vec![
            slot.access.clone(),
            slot.member.clone(),
            slot.constructor.clone(),
        ];
        for (origin, lhs, named, receiver) in origins {
            check_cancellation(cancel)?;
            let key = (owner.id, origin.name.span());
            if let Some(&known) = fields.get(&key) {
                symbols.push(known);
            } else {
                let mut discriminator = FIELD_RULE.as_bytes().to_vec();
                discriminator.extend_from_slice(origin.file.span().file().as_bytes());
                let mut inputs = vec![
                    origin.file.clone(),
                    origin.receiver.clone(),
                    origin.qualifier.clone(),
                ];
                inputs.sort_unstable();
                let mut parents = vec![
                    FactRef::Fact(compiler),
                    FactRef::Entity(owner.id),
                    FactRef::Fact(receiver.id),
                    FactRef::Fact(lhs.provenance),
                ];
                parents.sort_unstable();
                parents.dedup();
                let field = append_source_field(
                    &mut added,
                    SourceField {
                        owner,
                        name,
                        definition: &origin.name,
                        assignment: &origin.assignment,
                        definition_kind: "typescript.prototype_field.definition",
                        rule: FIELD_RULE,
                        producer: PRODUCER,
                        discriminator,
                        inputs,
                        parents,
                    },
                    limits,
                )?
                .ok_or(FirstSliceError::Identity)?;
                let provenance = added.provenance.last().ok_or(FirstSliceError::Identity)?.id;
                replace_site(
                    &mut added,
                    &mut removed,
                    lhs,
                    &[field],
                    provenance,
                    RelationPredicate::Writes,
                    CoverageStatus::Complete,
                )?;
                replace_site(
                    &mut added,
                    &mut removed,
                    named,
                    &[field],
                    provenance,
                    RelationPredicate::RefersTo,
                    CoverageStatus::Complete,
                )?;
                fields.insert(key, field);
                symbols.push(field);
            }
            evidence.extend([origin.name.clone(), origin.value.clone()]);
        }
        symbols.sort_unstable();
        symbols.dedup();
        evidence.extend(
            slot.lexical_receiver
                .as_ref()
                .map(|(source, _)| source.clone()),
        );
        evidence.sort_unstable();
        evidence.dedup();
        let mut parents = vec![
            FactRef::Fact(constructor.id),
            FactRef::Fact(reference.provenance),
        ];
        parents.extend(symbols.iter().copied().map(FactRef::Entity));
        parents.extend(slot.lexical_receiver.map(|(_, id)| FactRef::Fact(id)));
        parents.sort_unstable();
        let context = proof.build_context;
        let mut provenance = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: added.repository,
            generation: added.generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new(PRODUCER, "1", context.digest())
                .map_err(|_| FirstSliceError::Identity)?,
            binary_digest: content_hash(REFERENCE_RULE.as_bytes()),
            frontend_version: None,
            language: "typescript".into(),
            tier: AnalysisTier::TierD,
            build_context: context,
            input_sources: proof.input_sources.clone(),
            evidence_sources: evidence,
            derivation_parents: parents,
            rule: Some(REFERENCE_RULE.into()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
        replace_site(
            &mut added,
            &mut removed,
            reference,
            &symbols,
            provenance.id,
            RelationPredicate::RefersTo,
            CoverageStatus::Complete,
        )?;
        let reference_provenance = provenance.id;
        added.provenance.push(provenance);
        if let (Some(call), Some(origin)) = (&slot.invocation, slot.writes.last())
            && let Some(body) = &origin.callable
            && let Some(Some(target)) = callables.get(&body.span())
            && target.evidence.source.as_ref() == Some(body)
            && proof.input_sources.contains(&origin.file)
            && !occupied.contains(&slot.access.span())
            && let Some(previous) =
                native_site(&sites, &slot.access, OccurrenceRole::CallSite, INVOCATION)
            && previous.evidence.source.as_ref() == Some(&slot.access)
        {
            let mut proof = added
                .provenance
                .last()
                .ok_or(FirstSliceError::Identity)?
                .clone();
            proof.rule = Some(INVOCATION_RULE.into());
            proof.evidence_sources.extend([call.clone(), body.clone()]);
            proof.evidence_sources.sort_unstable();
            proof.evidence_sources.dedup();
            proof.derivation_parents.extend([
                FactRef::Fact(reference_provenance),
                FactRef::Fact(previous.provenance),
                FactRef::Entity(target.id),
            ]);
            proof.derivation_parents.sort_unstable();
            proof.derivation_parents.dedup();
            proof.id =
                derive_provenance_record_id(&proof).map_err(|_| FirstSliceError::Identity)?;
            // The final write is known on the import route. Instance mutation can still alter dispatch.
            replace_site(
                &mut admitted_calls,
                &mut replaced_calls,
                previous,
                &[target.id],
                proof.id,
                RelationPredicate::DispatchCandidate,
                CoverageStatus::Unknown,
            )?;
            admitted_calls.provenance.push(proof);
        }
    }
    super::commit_projection(document, removed, added, limits, cancel, admission)?;
    super::commit_projection(
        document,
        replaced_calls,
        admitted_calls,
        limits,
        cancel,
        admission,
    )
}
