//! Joins unanimous written re-exports to the native import roles and terminal declaration.
//! The compiler owns the route. Project semantics owns the physical declaration and use sites.
use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptProgramExplicitNamedInterfaceReexport as Observation, TypeScriptProgramRange,
};
use rootlight_ir::{
    ContainerRef, EntityFlag, EvidenceKind, OccurrenceTarget, derive_occurrence_record_id,
};

use rootlight_adapter_treesitter::{TypeScriptExplicitNameRoutes, TypeScriptExplicitNameSelection};

mod augmentation;
mod constructions;
mod export_assignment;
mod prototype_fields;
mod type_references;
mod vue_option_members;
mod wildcard;

const RULE: &str = "typescript.compiler-explicit-interface-import/1";
const PROJECT: &str = "/__rootlight_project__/";

enum RouteEvidence {
    Explicit,
    Assignment(export_assignment::Owner),
    Wildcard(wildcard::Closure),
    Augmented(Vec<augmentation::Contribution>),
}

impl RouteEvidence {
    fn kind(&self) -> EntityKind {
        match self {
            Self::Explicit | Self::Augmented(_) => EntityKind::Interface,
            Self::Assignment(_) => EntityKind::TypeAlias,
            Self::Wildcard(_) => EntityKind::Function,
        }
    }
    fn rule(&self) -> &'static str {
        match self {
            Self::Explicit => RULE,
            Self::Augmented(_) => "typescript.compiler-augmented-interface-reexport/1",
            Self::Assignment(_) => "typescript.compiler-export-assignment-type-import/1",
            Self::Wildcard(_) => "typescript.compiler-star-function-import/1",
        }
    }
}

struct Site {
    proof: RouteEvidence,
    consumer: SourceRef,
    barrel: SourceRef,
    leaf: SourceRef,
    field: SourceRef,
    import: SourceRef,
    export: SourceRef,
    public_field: SourceRef,
    remote_field: SourceRef,
    declaration: SourceRef,
    definition: SourceRef,
    public: String,
    remote: String,
}

struct Source<'a> {
    snapshot: &'a SourceSnapshot,
    text: &'a str,
    full: SourceRef,
    // UTF-8 sources use their original offsets. UTF-16 maps only the selected boundaries.
    offsets: Option<BTreeMap<usize, u64>>,
}

impl Source<'_> {
    fn reference(&self, range: TypeScriptProgramRange) -> Option<SourceRef> {
        if self.text.get(range.start..range.end).is_none() {
            return None;
        }
        let offset = |i| match &self.offsets {
            None => u64::try_from(i).ok(),
            Some(table) => table.get(&i).copied(),
        };
        let span = SourceSpan::new(
            self.snapshot.file(),
            offset(range.start)?,
            offset(range.end)?,
        )
        .ok()?;
        Some(SourceRef::new(
            self.full.repository(),
            self.full.generation(),
            span,
            self.full.content_hash(),
            None,
        ))
    }
}

fn boundaries<'a>(
    rows: impl Iterator<Item = &'a Observation>,
) -> Result<BTreeMap<&'a str, BTreeSet<usize>>, FirstSliceError> {
    let mut points = BTreeMap::<_, BTreeSet<_>>::new();
    for row in rows {
        let mut add =
            |path: &'a str, ranges: &[TypeScriptProgramRange]| -> Result<(), FirstSliceError> {
                let offsets = points
                    .entry(
                        path.strip_prefix(PROJECT)
                            .ok_or(FirstSliceError::Identity)?,
                    )
                    .or_default();
                for range in ranges {
                    offsets.extend([range.start, range.end]);
                }
                Ok(())
            };
        add(&row.source, &[row.import.statement, row.import.name])?;
        add(
            &row.barrel.path,
            &[row.barrel.statement, row.barrel.public, row.barrel.remote],
        )?;
        add(&row.target.path, &[interface_range(row)?, row.target.name])?;
    }
    Ok(points)
}

fn interface_range(row: &Observation) -> Result<TypeScriptProgramRange, FirstSliceError> {
    Ok(TypeScriptProgramRange {
        start: row
            .target
            .declaration
            .start
            .checked_add("export ".len())
            .ok_or(FirstSliceError::Identity)?,
        end: row.target.declaration.end,
    })
}

fn observe_source<'a>(
    doc: &NormalizedIrDocument,
    snapshot: &'a SourceSnapshot,
    text: &'a str,
    wanted: &BTreeSet<usize>,
    cancel: &Cancellation,
) -> Result<Option<Source<'a>>, FirstSliceError> {
    let bytes = snapshot.content();
    let offsets = if bytes == text.as_bytes() {
        None
    } else {
        let Some(view) = rootlight_vfs::SourceText::parse(bytes, cancel)
            .map_err(|e| FirstSliceError::Cancelled(e.reason()))?
        else {
            return Ok(None);
        };
        if view.encoding() == rootlight_vfs::TextEncoding::Utf8 {
            return Ok(None);
        }
        let mut table = BTreeMap::new();
        let mut physical = 2_usize;
        let mut decoded = 0_usize;
        let mut chars = text.chars();
        for (index, ch) in view.chars().enumerate() {
            if index % 1024 == 0 {
                check_cancellation(cancel)?;
            }
            if chars.next() != Some(ch) {
                return Ok(None);
            }
            if wanted.contains(&decoded) {
                table.insert(
                    decoded,
                    u64::try_from(physical).map_err(|_| FirstSliceError::Limits)?,
                );
            }
            decoded += ch.len_utf8();
            physical += view.encoding().character_bytes(ch);
        }
        if chars.next().is_some() {
            return Ok(None);
        }
        if wanted.contains(&decoded) {
            table.insert(
                decoded,
                u64::try_from(physical).map_err(|_| FirstSliceError::Limits)?,
            );
        }
        Some(table)
    };
    let end = u64::try_from(bytes.len()).map_err(|_| FirstSliceError::Limits)?;
    let full = SourceRef::new(
        doc.repository,
        doc.generation,
        SourceSpan::new(snapshot.file(), 0, end).map_err(|_| FirstSliceError::Identity)?,
        snapshot.content_hash(),
        None,
    );
    Ok(Some(Source {
        snapshot,
        text,
        full,
        offsets,
    }))
}

fn field(
    row: &Observation,
    sources: &BTreeMap<&str, Source<'_>>,
) -> Result<Option<Site>, FirstSliceError> {
    let get = |path: &str| path.strip_prefix(PROJECT).and_then(|p| sources.get(p));
    let (Some(consumer), Some(barrel), Some(leaf)) = (
        get(&row.source),
        get(&row.barrel.path),
        get(&row.target.path),
    ) else {
        return Ok(None);
    };
    let interface = interface_range(row)?;
    let build = || {
        Some(Site {
            proof: RouteEvidence::Explicit,
            consumer: consumer.full.clone(),
            barrel: barrel.full.clone(),
            leaf: leaf.full.clone(),
            field: consumer.reference(row.import.name)?,
            import: consumer.reference(row.import.statement)?,
            export: barrel.reference(row.barrel.statement)?,
            public_field: barrel.reference(row.barrel.public)?,
            remote_field: barrel.reference(row.barrel.remote)?,
            declaration: leaf.reference(interface)?,
            definition: leaf.reference(row.target.name)?,
            public: consumer
                .text
                .get(row.import.name.start..row.import.name.end)?
                .to_owned(),
            remote: leaf
                .text
                .get(row.target.name.start..row.target.name.end)?
                .to_owned(),
        })
    };
    Ok(build())
}

// Duplicate physical identities prevent promotion. Restrict each index to the selected sources and fields.
fn insert<K: Ord, V>(map: &mut BTreeMap<K, Option<V>>, key: K, value: V) {
    map.entry(key)
        .and_modify(|item| *item = None)
        .or_insert(Some(value));
}

#[derive(Default)]
struct Frame<'a> {
    files: BTreeMap<FileId, Option<&'a FileRecord>>,
    producers: BTreeMap<FactId, Option<&'a ProvenanceRecord>>,
    modules: BTreeMap<FileId, Option<&'a EntityRecord>>,
    declarations: BTreeMap<(SourceSpan, EntityKind, String), Option<&'a EntityRecord>>,
    reference_declarations: BTreeMap<SymbolId, Option<&'a EntityRecord>>,
    callback_owners: BTreeMap<SymbolId, Option<&'a EntityRecord>>,
    definitions: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
    roles: BTreeMap<(SourceSpan, OccurrenceRole), Option<&'a OccurrenceRecord>>,
    edges: BTreeMap<SymbolId, Option<&'a RelationRecord>>,
    gaps: BTreeMap<SourceSpan, Option<&'a SkippedRegion>>,
    reference_gaps: BTreeMap<SourceSpan, Vec<&'a SkippedRegion>>,
    outgoing: BTreeMap<FactId, Vec<&'a RelationRecord>>,
    declares: BTreeMap<SymbolId, Option<&'a RelationRecord>>,
    call_incidence: BTreeSet<SourceSpan>,
}

impl<'a> Frame<'a> {
    fn new(
        doc: &'a NormalizedIrDocument,
        sites: &[Site],
        constructors: &[constructions::Construction],
        type_refs: &[type_references::Reference<'_>],
        cancel: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut frame = Self::default();
        let mut file_ids: BTreeSet<_> = sites
            .iter()
            .flat_map(|s| [&s.consumer, &s.barrel, &s.leaf])
            .map(|s| s.span().file())
            .collect();
        let mut uses: BTreeSet<_> = sites.iter().map(|s| s.field.span()).collect();
        let mut declarations: BTreeSet<_> = sites.iter().map(|s| s.declaration.span()).collect();
        let mut names: BTreeSet<_> = sites.iter().map(|s| s.definition.span()).collect();
        for site in sites {
            if let RouteEvidence::Wildcard(proof) = &site.proof {
                file_ids.extend(proof.modules.iter().map(|s| s.span().file()));
            }
            if let RouteEvidence::Augmented(contributions) = &site.proof {
                for c in contributions {
                    file_ids.insert(c.file.span().file());
                    declarations.extend([c.owner.span(), c.declaration.span()]);
                    names.extend([c.literal.span(), c.name.span()]);
                }
            }
            let RouteEvidence::Assignment(owner) = &site.proof else {
                continue;
            };
            uses.insert(owner.operand.span());
            for declaration in [&owner.class, &owner.namespace] {
                declarations.insert(declaration.extent.span());
                names.insert(declaration.name.span());
            }
        }
        let mut constructor_fields = BTreeSet::new();
        for site in constructors {
            file_ids.extend(site.inputs.iter().map(|s| s.span().file()));
            uses.insert(site.call.span());
            constructor_fields.extend([site.call.span(), site.written.span()]);
            declarations.insert(site.declaration.span());
            names.insert(site.definition.span());
            if let Some(method) = &site.method {
                declarations.insert(method.span());
            }
        }
        let mut reference_names = BTreeSet::new();
        let mut reference_sites = BTreeSet::new();
        for written in type_refs {
            check_cancellation(cancel)?;
            file_ids.insert(written.site.span().file());
            uses.insert(written.site.span());
            reference_sites.insert((written.site.span(), written.role));
            for target in &written.targets {
                file_ids.insert(target.name.span().file());
                names.insert(target.name.span());
                reference_names.insert(target.name.span());
            }
        }
        for file in &doc.files {
            check_cancellation(cancel)?;
            if file_ids.contains(&file.id) {
                insert(&mut frame.files, file.id, file);
            }
        }
        let producers: BTreeSet<_> = frame
            .files
            .values()
            .flatten()
            .map(|f| f.provenance)
            .collect();
        for producer in &doc.provenance {
            check_cancellation(cancel)?;
            if producers.contains(&producer.id)
                || producer.producer_kind == ProducerKind::Parser
                    && producer.language == "typescript"
                    && producer
                        .input_sources
                        .iter()
                        .any(|s| file_ids.contains(&s.span().file()))
            {
                insert(&mut frame.producers, producer.id, producer);
            }
        }
        let mut constructor_owners = BTreeSet::new();
        let mut existing_references = BTreeSet::new();
        let mut reference_declarations = BTreeSet::new();
        for row in &doc.occurrences {
            check_cancellation(cancel)?;
            let span = row.source.span();
            if constructor_fields.contains(&span)
                && row.role == OccurrenceRole::CallSite
                && let Some(owner) = row.enclosing
            {
                constructor_owners.insert(owner);
            }
            if uses.contains(&span) {
                insert(&mut frame.roles, (span, row.role), row);
            }
            if reference_sites.contains(&(span, row.role)) {
                existing_references.insert(row.id);
            }
            if row.role == OccurrenceRole::Definition && names.contains(&span) {
                insert(&mut frame.definitions, span, row);
                if reference_names.contains(&span)
                    && let OccurrenceTarget::Resolved { symbol } = row.target
                {
                    reference_declarations.insert(symbol);
                }
            }
        }
        for entity in &doc.entities {
            check_cancellation(cancel)?;
            if entity.kind == EntityKind::Closure && constructor_owners.contains(&entity.id) {
                insert(&mut frame.callback_owners, entity.id, entity);
            }
            if reference_declarations.contains(&entity.id) {
                insert(&mut frame.reference_declarations, entity.id, entity);
            }
            match (entity.kind, entity.container, &entity.evidence.source) {
                (EntityKind::Module, Some(ContainerRef::File(file)), _)
                    if file_ids.contains(&file) =>
                {
                    insert(&mut frame.modules, file, entity)
                }
                (
                    EntityKind::Interface
                    | EntityKind::TypeAlias
                    | EntityKind::Class
                    | EntityKind::Namespace
                    | EntityKind::Method
                    | EntityKind::Function,
                    _,
                    Some(source),
                ) if declarations.contains(&source.span()) => insert(
                    &mut frame.declarations,
                    (source.span(), entity.kind, entity.canonical_name.clone()),
                    entity,
                ),
                _ => {}
            }
        }
        let entities: BTreeSet<_> = frame
            .declarations
            .values()
            .flatten()
            .map(|e| e.id)
            .collect();
        let existing: BTreeSet<_> = sites
            .iter()
            .filter(|s| matches!(s.proof, RouteEvidence::Augmented(_)))
            .flat_map(|s| {
                [OccurrenceRole::Reference, OccurrenceRole::ImportUse]
                    .into_iter()
                    .filter_map(|role| {
                        frame
                            .roles
                            .get(&(s.field.span(), role))
                            .copied()
                            .flatten()
                            .map(|o| o.id)
                    })
            })
            .collect();
        for edge in &doc.relations {
            if let RelationEndpoint::Occurrence(id) = edge.subject
                && (existing.contains(&id) || existing_references.contains(&id))
            {
                frame.outgoing.entry(id).or_default().push(edge);
            }
            check_cancellation(cancel)?;
            if let (RelationEndpoint::Entity(child), RelationPredicate::Declares) =
                (edge.object, edge.predicate)
                && entities.contains(&child)
            {
                insert(&mut frame.declares, child, edge);
            }
            if matches!(
                edge.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            ) && let Some(at) = &edge.evidence.source
                && constructor_fields.contains(&at.span())
            {
                frame.call_incidence.insert(at.span());
            }
            if let (RelationEndpoint::Entity(owner), RelationPredicate::DefinesAt) =
                (edge.subject, edge.predicate)
                && entities.contains(&owner)
            {
                insert(&mut frame.edges, owner, edge);
            }
        }
        for gap in &doc.skipped_regions {
            check_cancellation(cancel)?;
            if uses.contains(&gap.source.span())
                && gap.domain == IrFactDomain::Relations
                && matches!(
                    gap.detail.as_str(),
                    "ecmascript-import-name-target-unavailable"
                        | "ecmascript-constructor-binding-and-dispatch-unavailable"
                )
            {
                insert(&mut frame.gaps, gap.source.span(), gap);
            }
            if gap.domain == IrFactDomain::Relations
                && gap.detail == "ecmascript-member-target-unavailable"
                && reference_sites.contains(&(gap.source.span(), OccurrenceRole::TypeUse))
            {
                frame
                    .reference_gaps
                    .entry(gap.source.span())
                    .or_default()
                    .push(gap);
            }
        }
        Ok(frame)
    }

    fn native_file(&self, expected: &SourceRef) -> Option<&'a FileRecord> {
        let file = self.files.get(&expected.span().file()).copied().flatten()?;
        let producer = self.producers.get(&file.provenance).copied().flatten()?;
        (file.repository == expected.repository()
            && file.generation == expected.generation()
            && file.language == "typescript"
            && !file.generated
            && file.content_hash == expected.content_hash()
            && expected.span().start_byte() == 0
            && file.byte_length == expected.span().end_byte()
            && physical(&file.evidence, expected)
            && producer.repository == file.repository
            && producer.generation == file.generation
            && producer.producer_kind == ProducerKind::Derivation
            && producer.producer.name() == "rootlight-project-semantics"
            && producer.frontend_version.as_deref() == Some("rootlight-project-structural-v1")
            && producer.rule.as_deref() == Some("rootlight.project-structural.v1")
            && producer.language == "typescript"
            && producer.tier == AnalysisTier::TierB
            && producer.derivation_parents.is_empty()
            && producer.input_sources.as_slice() == std::slice::from_ref(expected)
            && producer.evidence_sources.as_slice() == std::slice::from_ref(expected)
            && derive_provenance_record_id(producer).ok() == Some(producer.id))
        .then_some(file)
    }

    fn parser_source(&self, id: FactId, source: &SourceRef) -> bool {
        let Some(p) = self.producers.get(&id).copied().flatten() else {
            return false;
        };
        p.repository == source.repository()
            && p.generation == source.generation()
            && p.producer_kind == ProducerKind::Parser
            && p.producer.name() == "rootlight-first-slice-treesitter"
            && p.language == "typescript"
            && p.tier == AnalysisTier::TierD
            && p.rule.is_none()
            && p.input_sources.as_slice() == std::slice::from_ref(source)
            && p.evidence_sources.as_slice() == std::slice::from_ref(source)
            && p.derivation_parents.is_empty()
            && derive_provenance_record_id(p).ok() == Some(p.id)
    }

    fn selection(&self, site: &Site) -> Option<Selection<'a>> {
        let consumer = self.native_file(&site.consumer)?;
        let barrel = self.native_file(&site.barrel)?;
        let leaf = self.native_file(&site.leaf)?;
        let module = self.modules.get(&leaf.id).copied().flatten()?;
        let target = self
            .declarations
            .get(&(
                site.declaration.span(),
                site.proof.kind(),
                site.remote.clone(),
            ))
            .copied()
            .flatten()?;
        let definition = self
            .definitions
            .get(&site.definition.span())
            .copied()
            .flatten()?;
        let defines = self.edges.get(&target.id).copied().flatten()?;
        let role = |r| self.roles.get(&(site.field.span(), r)).copied().flatten();
        let roles = [
            role(OccurrenceRole::Reference)?,
            role(OccurrenceRole::ImportUse)?,
        ];
        let mut extra_targets = BTreeSet::new();
        let mut removed_edges = Vec::new();
        let gap = self.gaps.get(&site.field.span()).copied().flatten();
        let previous = match &roles[0].target {
            unresolved @ OccurrenceTarget::Unresolved { text_hash }
                if *text_hash == roles[0].syntactic_text_hash && gap.is_some() =>
            {
                unresolved
            }
            resolved @ OccurrenceTarget::Resolved { symbol }
                if matches!(site.proof, RouteEvidence::Augmented(_))
                    && *symbol == target.id
                    && gap.is_none() =>
            {
                for role in roles {
                    let [edge] = self.outgoing.get(&role.id)?.as_slice() else {
                        return None;
                    };
                    if !augmentation::owned_edge(role, edge, target.id) {
                        return None;
                    }
                    removed_edges.push(*edge);
                }
                resolved
            }
            _ => return None,
        };
        if gap.is_some_and(|gap| {
            gap.repository != consumer.repository
                || gap.generation != consumer.generation
                || gap.reason != SkippedRegionReason::UnsupportedConstruct
                || gap.source != site.field
                || gap.provenance != consumer.provenance
                || !physical(&gap.evidence, &site.field)
                || derive_skipped_region_id(gap).ok() != Some(gap.id)
        }) {
            return None;
        }
        let (expected_parent, extra_parents) = match &site.proof {
            RouteEvidence::Assignment(assignment) => assignment.authenticate(self, leaf, module)?,
            RouteEvidence::Wildcard(proof) => (
                module.id,
                proof
                    .modules
                    .iter()
                    .map(|source| {
                        self.native_file(source)
                            .map(|file| FactRef::Fact(file.provenance))
                    })
                    .collect::<Option<Vec<_>>>()?,
            ),
            RouteEvidence::Augmented(contributions) => {
                let mut parents = Vec::new();
                for item in contributions {
                    let (symbol, provenance) = item.authenticate(self, &site.remote)?;
                    if symbol == target.id || !extra_targets.insert(symbol) {
                        return None;
                    }
                    parents.extend(provenance);
                }
                (module.id, parents)
            }
            RouteEvidence::Explicit => (module.id, Vec::new()),
        };
        let definition_kind = if matches!(site.proof, RouteEvidence::Wildcard(_)) {
            "typescript.identifier.definition"
        } else {
            "typescript.type_identifier.definition"
        };
        let physical_target = OccurrenceTarget::Resolved { symbol: target.id };
        if [module, target].iter().any(|entity| {
            entity.repository != leaf.repository || entity.generation != leaf.generation
        }) || definition.repository != leaf.repository
            || definition.generation != leaf.generation
            || definition.file != leaf.id
            || defines.repository != leaf.repository
            || defines.generation != leaf.generation
            || module.provenance != leaf.provenance
            || module.canonical_name != leaf.path
            || module.language != "typescript"
            || module.tier != AnalysisTier::TierB
            || module.flags != [EntityFlag::Synthetic]
            || !physical(&module.evidence, &site.leaf)
            || target.provenance != leaf.provenance
            || target.kind != site.proof.kind()
            || target.container != Some(ContainerRef::Entity(expected_parent))
            || target.language != "typescript"
            || target.tier != AnalysisTier::TierB
            || target.canonical_name != site.remote
            || target.display_name != site.remote
            || target.flags.iter().any(|f| {
                matches!(
                    f,
                    EntityFlag::External | EntityFlag::Generated | EntityFlag::Synthetic
                )
            })
            || !physical(&target.evidence, &site.declaration)
            || definition.target != physical_target
            || definition.enclosing != Some(target.id)
            || definition.provenance != leaf.provenance
            || definition.syntax_kind != definition_kind
            || definition.source != site.definition
            || definition.syntactic_text_hash != content_hash(site.remote.as_bytes())
            || !physical(&definition.evidence, &site.definition)
            || derive_occurrence_record_id(definition).ok() != Some(definition.id)
            || defines.object != RelationEndpoint::Occurrence(definition.id)
            || defines.evidence_kind != EvidenceKind::Syntax
            || defines.provenance != leaf.provenance
            || !physical(&defines.evidence, &site.declaration)
            || derive_relation_record_id(defines).ok() != Some(defines.id)
            || roles.iter().any(|r| {
                r.repository != consumer.repository
                    || r.generation != consumer.generation
                    || r.provenance != consumer.provenance
                    || r.source != site.field
                    || r.file != consumer.id
                    || r.syntax_kind != "typescript.import_name.reference"
                    || r.syntactic_text_hash != content_hash(site.public.as_bytes())
                    || &r.target != previous
                    || !physical(&r.evidence, &site.field)
                    || derive_occurrence_record_id(r).ok() != Some(r.id)
            })
        {
            return None;
        }
        Some(Selection {
            extra_targets,
            removed_edges,
            extra_parents,
            roles,
            gap,
            target,
            definition,
            defines,
            producers: [consumer.provenance, barrel.provenance, leaf.provenance],
        })
    }
}

fn physical(evidence: &FactEvidence, source: &SourceRef) -> bool {
    evidence.source.as_ref() == Some(source) && evidence.derivation.is_empty()
}

struct Selection<'a> {
    extra_targets: BTreeSet<SymbolId>,
    removed_edges: Vec<&'a RelationRecord>,
    extra_parents: Vec<FactRef>,
    roles: [&'a OccurrenceRecord; 2],
    gap: Option<&'a SkippedRegion>,
    target: &'a EntityRecord,
    definition: &'a OccurrenceRecord,
    defines: &'a RelationRecord,
    producers: [FactId; 3],
}
impl Selection<'_> {
    fn append(
        &self,
        site: &Site,
        compiler: &ProvenanceRecord,
        response: FactId,
        removed: &mut NormalizedIrDocument,
        added: &mut NormalizedIrDocument,
    ) -> Result<(), FirstSliceError> {
        let mut parents = vec![
            FactRef::Fact(compiler.id),
            FactRef::Fact(response),
            FactRef::Entity(self.target.id),
            FactRef::Fact(self.definition.id),
            FactRef::Fact(self.defines.id),
        ];
        parents.extend(self.producers.map(FactRef::Fact));
        parents.extend_from_slice(&self.extra_parents);
        parents.sort_unstable();
        parents.dedup();
        let mut inputs = vec![
            site.consumer.clone(),
            site.barrel.clone(),
            site.leaf.clone(),
        ];
        if let RouteEvidence::Wildcard(proof) = &site.proof {
            inputs.extend_from_slice(&proof.modules);
        }
        if let RouteEvidence::Augmented(rows) = &site.proof {
            inputs.extend(rows.iter().map(|r| r.file.clone()));
        }
        inputs.sort_unstable();
        inputs.dedup();
        let mut evidence = vec![
            site.import.clone(),
            site.export.clone(),
            site.declaration.clone(),
            site.definition.clone(),
        ];
        if let RouteEvidence::Wildcard(proof) = &site.proof {
            evidence.extend_from_slice(&proof.routes);
        }
        if let RouteEvidence::Assignment(owner) = &site.proof {
            evidence.extend([
                owner.operand.clone(),
                owner.class.extent.clone(),
                owner.namespace.extent.clone(),
            ]);
        }
        if let RouteEvidence::Augmented(rows) = &site.proof {
            for r in rows {
                evidence.extend([
                    r.declaration.clone(),
                    r.name.clone(),
                    r.owner.clone(),
                    r.literal.clone(),
                ]);
            }
        }
        evidence.sort_unstable();
        evidence.dedup();
        let rule = site.proof.rule();
        let mut producer = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: compiler.repository,
            generation: compiler.generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new(
                "rootlight-typescript-imports",
                "1",
                compiler.build_context.digest(),
            )
            .map_err(|_| FirstSliceError::Identity)?,
            binary_digest: content_hash(rule.as_bytes()),
            frontend_version: None,
            language: "typescript".into(),
            tier: AnalysisTier::TierB,
            build_context: compiler.build_context,
            input_sources: inputs,
            evidence_sources: evidence,
            derivation_parents: parents,
            rule: Some(rule.into()),
        };
        producer.id =
            derive_provenance_record_id(&producer).map_err(|_| FirstSliceError::Identity)?;
        let mut targets = self.extra_targets.clone();
        targets.insert(self.target.id);
        let selected = if targets.len() == 1 {
            OccurrenceTarget::Resolved {
                symbol: self.target.id,
            }
        } else {
            OccurrenceTarget::Candidates {
                symbols: targets.iter().copied().collect(),
                total_count: targets.len() as u64,
                completeness: rootlight_ir::CoverageStatus::Complete,
            }
        };
        for native in self.roles {
            let mut bound = native.clone();
            bound.provenance = producer.id;
            bound.target = selected.clone();
            bound.id =
                derive_occurrence_record_id(&bound).map_err(|_| FirstSliceError::Identity)?;
            for symbol in &targets {
                let mut edge = RelationRecord {
                    id: FactId::from_bytes([0; 20]),
                    repository: bound.repository,
                    generation: bound.generation,
                    subject: RelationEndpoint::Occurrence(bound.id),
                    predicate: RelationPredicate::RefersTo,
                    object: RelationEndpoint::Entity(*symbol),
                    confidence: bound.confidence,
                    evidence_kind: EvidenceKind::Derived,
                    provenance: producer.id,
                    evidence: bound.evidence.clone(),
                };
                edge.id =
                    derive_relation_record_id(&edge).map_err(|_| FirstSliceError::Identity)?;
                added.relations.push(edge);
            }
            removed.occurrences.push(native.clone());
            added.occurrences.push(bound);
        }
        if let Some(gap) = self.gap {
            removed.skipped_regions.push(gap.clone());
        }
        removed
            .relations
            .extend(self.removed_edges.iter().map(|e| (**e).clone()));
        added.provenance.push(producer);
        Ok(())
    }
}

/// Runs after the generation's authenticated compiler packet and native project inputs are attached.
/// Both written roles and the corresponding uncertainty retire together.
#[expect(
    clippy::too_many_arguments,
    reason = "the transaction shares the compiler packet, physical source frame and project quotas"
)]
pub(super) fn project(
    document: &mut NormalizedIrDocument,
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
    sources: &[RustSourceInput],
    compiler: FactId,
    response: FactId,
    routes: Option<&TypeScriptProjectRoutes<'_>>,
    reviewed: Option<&ReviewedVueCompilerExecution>,
    limits: &IrLimits,
    cancel: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    let has_native_routes = routes.is_some();
    let empty_routes = BTreeMap::new();
    let routes = routes.unwrap_or(&empty_routes);
    let mut observations = BTreeMap::new();
    for program in &result.programs {
        for row in program.explicit_named_interface_reexports.iter().flatten() {
            check_cancellation(cancel)?;
            // Native packet validation already established agreement in every applicable Program.
            observations
                .entry((row.source.as_str(), row.import.name.start))
                .or_insert(row);
        }
    }
    let assignments = export_assignment::rows(result, cancel)?;
    let stars = wildcard::rows(result, cancel)?;
    let augmented = augmentation::rows(result, cancel)?;
    let constructor_rows = constructions::witnesses(result, cancel)?;
    let type_rows = type_references::witnesses(result, cancel)?;
    if observations.is_empty()
        && assignments.is_empty()
        && stars.is_empty()
        && augmented.is_empty()
        && constructor_rows.is_empty()
        && type_rows.is_empty()
    {
        return Ok(());
    }
    let snapshots: BTreeMap<_, _> = sources
        .iter()
        .map(|entry| (entry.snapshot.path().as_str(), &entry.snapshot))
        .collect();
    let mut required = boundaries(observations.values().copied())?;
    export_assignment::add_boundaries(&assignments, &mut required)?;
    wildcard::add_boundaries(&stars, &mut required)?;
    augmentation::add_boundaries(&augmented, &mut required)?;
    let mut constructor_boundaries = BTreeMap::new();
    for row in &constructor_rows {
        row.boundaries(&mut constructor_boundaries);
    }
    for (path, offsets) in &constructor_boundaries {
        required.entry(path.as_str()).or_default().extend(offsets);
    }
    for row in &type_rows {
        row.boundaries(&mut required);
    }
    if has_native_routes && let Some(review) = reviewed {
        vue_option_members::add_subclass_boundaries(result, review, &mut required, cancel)?;
    }
    let mut input = BTreeMap::new();
    // The packet cap bounds the number of candidate windows. Each participating source is decoded once.
    for source in &request.sources {
        check_cancellation(cancel)?;
        let Some(offsets) = required.get(source.path.as_str()) else {
            continue;
        };
        let snapshot = snapshots
            .get(source.path.as_str())
            .ok_or(FirstSliceError::Identity)?;
        if let Some(selected) = observe_source(document, snapshot, &source.text, offsets, cancel)? {
            input.insert(source.path.as_str(), selected);
        }
    }
    let mut names = BTreeMap::<FileId, Option<TypeScriptExplicitNameRoutes<'_>>>::new();
    let mut remaining_work = 2_000_000;
    let mut remaining_names = 16_384;
    let mut sites = Vec::new();
    for path in observations
        .values()
        .map(|row| row.barrel.path.as_str())
        .chain(stars.iter().map(|row| row.barrel.path.as_str()))
        .chain(augmented.iter().map(|row| row.barrel.path.as_str()))
    {
        check_cancellation(cancel)?;
        let Some(source) = path.strip_prefix(PROJECT).and_then(|p| input.get(p)) else {
            continue;
        };
        let id = source.snapshot.file();
        if let std::collections::btree_map::Entry::Vacant(entry) = names.entry(id) {
            let inventory = routes
                .get(&id)
                .filter(|(hash, _)| *hash == source.snapshot.content_hash());
            let census = if let Some((_, inventory)) = inventory {
                match inventory.explicit_named_exports(
                    source.snapshot.content(),
                    &mut remaining_work,
                    &mut remaining_names,
                    cancel,
                ) {
                    Ok(census) => census,
                    Err(_) => {
                        check_cancellation(cancel)?;
                        None
                    }
                }
            } else {
                None
            };
            entry.insert(census);
        }
    }
    for row in augmented {
        check_cancellation(cancel)?;
        if let Some(site) = augmentation::site(row, &input, &names) {
            sites.push(site);
        }
    }
    for row in stars {
        check_cancellation(cancel)?;
        if let Some(site) = wildcard::site(row, &input, routes, &names) {
            sites.push(site);
        }
    }
    for observation in observations.into_values() {
        check_cancellation(cancel)?;
        let Some(site) = field(observation, &input)? else {
            continue;
        };
        let id = site.barrel.span().file();
        if let Some(Some(census)) = names.get(&id)
            && let TypeScriptExplicitNameSelection::Route(written) = census.select(&site.public)
            && written.remote == site.remote
            && written.public_span == site.public_field.span()
            && written.remote_span == site.remote_field.span()
            && written.statement == site.export.span()
        {
            sites.push(site);
        }
    }
    sites.extend(
        assignments
            .into_iter()
            .filter_map(|row| export_assignment::site(row, &input)),
    );
    if !has_native_routes {
        sites.clear();
    }
    let mut constructors = Vec::new();
    let mut prototype_slots = Vec::new();
    let mut option_hosts = Vec::new();
    let mut local_constructions = Vec::new();
    let mut prototype_syntax = prototype_fields::Syntax::default();
    let agreed_constructors = if has_native_routes {
        prototype_fields::unanimous_sites(result, cancel)?
    } else {
        BTreeSet::new()
    };
    let reviewed = reviewed.filter(|_| {
        result.programs.iter().any(|program| {
            program
                .vue_template_witnesses
                .as_ref()
                .is_some_and(|rows| !rows.is_empty())
        })
    });
    for row in constructor_rows {
        check_cancellation(cancel)?;
        if let Some(site) = row.site(&input) {
            if let constructions::Witness::Function(written, route) = &row
                && agreed_constructors.contains(&(written.source.as_str(), written.callee.start))
            {
                if let Some(review) = reviewed
                    && let Some(host) = vue_option_members::Host::reviewed(
                        &site,
                        written,
                        route,
                        review,
                        &input,
                        routes,
                        &mut prototype_syntax,
                        &mut remaining_work,
                        cancel,
                    )?
                {
                    option_hosts.push(host);
                }
                if let Some(slot) = prototype_syntax.slot(
                    written,
                    route,
                    &input,
                    routes,
                    &mut remaining_work,
                    cancel,
                )? {
                    prototype_slots.push(slot);
                } else if let Some(binding) = prototype_syntax.binding(
                    written,
                    &input,
                    routes,
                    &mut remaining_work,
                    cancel,
                )? {
                    local_constructions.push(prototype_fields::LocalConstruction {
                        site: written,
                        route,
                        binding,
                    });
                }
            }
            constructors.push(site);
        }
    }
    prototype_slots.extend(prototype_fields::local_slots(
        document,
        &mut prototype_syntax,
        local_constructions,
        &input,
        routes,
        &mut remaining_work,
        cancel,
    )?);
    let mut type_refs = Vec::new();
    for row in &type_rows {
        check_cancellation(cancel)?;
        if let Some(written) = row.project(&input) {
            type_refs.push(written);
        }
    }
    if sites.is_empty() && constructors.is_empty() && type_refs.is_empty() {
        return Ok(());
    }
    let frame = Frame::new(document, &sites, &constructors, &type_refs, cancel)?;
    let compiler_id = compiler;
    let compiler = document
        .provenance
        .iter()
        .find(|p| p.id == compiler_id)
        .ok_or(FirstSliceError::Identity)?;
    let mut added = NormalizedIrDocument::empty(document.repository, document.generation);
    let mut removed = NormalizedIrDocument::empty(document.repository, document.generation);
    added.version = document.version;
    removed.version = document.version;
    for site in sites {
        check_cancellation(cancel)?;
        if let Some(selection) = frame.selection(&site) {
            selection.append(&site, compiler, response, &mut removed, &mut added)?;
        }
    }
    let mut constructor_added =
        NormalizedIrDocument::empty(document.repository, document.generation);
    let mut constructor_removed =
        NormalizedIrDocument::empty(document.repository, document.generation);
    constructor_added.version = document.version;
    constructor_removed.version = document.version;
    for site in constructors {
        check_cancellation(cancel)?;
        site.append(
            &frame,
            compiler,
            response,
            &mut constructor_removed,
            &mut constructor_added,
        )?;
    }
    let mut reference_added = NormalizedIrDocument::empty(document.repository, document.generation);
    let mut reference_removed =
        NormalizedIrDocument::empty(document.repository, document.generation);
    reference_added.version = document.version;
    reference_removed.version = document.version;
    for site in type_refs {
        check_cancellation(cancel)?;
        site.append(
            &frame,
            compiler,
            response,
            &mut reference_removed,
            &mut reference_added,
        )?;
    }
    // A blocked constructor retains only its cohort. Name repairs keep their original admission priority.
    commit_projection(document, removed, added, limits, cancel, admission)?;
    commit_projection(
        document,
        constructor_removed,
        constructor_added,
        limits,
        cancel,
        admission,
    )?;
    commit_projection(
        document,
        reference_removed,
        reference_added,
        limits,
        cancel,
        admission,
    )?;
    prototype_fields::project(
        document,
        &input,
        prototype_slots,
        compiler_id,
        limits,
        cancel,
        admission,
    )?;
    if let Some(review) = reviewed {
        vue_option_members::project(
            document,
            &input,
            option_hosts,
            routes,
            &mut prototype_syntax,
            (review, result, sources),
            (compiler_id, limits),
            &mut remaining_work,
            cancel,
            admission,
        )?;
    }
    Ok(())
}

fn commit_projection(
    document: &mut NormalizedIrDocument,
    removed: NormalizedIrDocument,
    added: NormalizedIrDocument,
    limits: &IrLimits,
    cancel: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    if added.occurrences.is_empty() {
        return Ok(());
    }
    // Rows only borrow the current graph until their complete preimages and new provenance are owned.
    admission(
        normalized_document_serialized_bytes(&added)?
            .checked_add(normalized_document_serialized_bytes(&removed)?)
            .ok_or(FirstSliceError::Limits)?,
    )?;
    let plan = crate::supplemental_module_occurrences::RepairPlan::compiler_names(removed, added);
    match plan.admit_generation(document, limits, cancel) {
        Ok(transaction) => transaction.commit(cancel),
        // A retained consumer of an old ID or a full projection quota preserves the original pair.
        Err(
            FirstSliceError::Identity
            | FirstSliceError::Limits
            | FirstSliceError::ResourceLimit { .. },
        ) => Ok(()),
        Err(error) => Err(error),
    }
}
