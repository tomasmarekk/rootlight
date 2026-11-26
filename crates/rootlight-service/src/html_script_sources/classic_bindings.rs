//! Reconciles written names across a complete, ordered classic script prefix.

use std::ops::Range;

use rootlight_adapter_treesitter::{
    NativeClassicScriptName, NativeClassicScriptNameKind as NameKind, NativeClassicScriptNames,
};
use rootlight_ir::EntityFlag;

use super::*;

const RULE: &str = "html.classic-script-global/1";
const PRODUCER: &str = "rootlight-html-classic-bindings";

type RoleSites<'a> = BTreeMap<(SourceSpan, OccurrenceRole), Option<&'a OccurrenceRecord>>;

fn physical(file: &SourceRef, bytes: &Range<usize>) -> Result<SourceRef, FirstSliceError> {
    let span = SourceSpan::new(
        file.span().file(),
        u64::try_from(bytes.start).map_err(|_| FirstSliceError::Limits)?,
        u64::try_from(bytes.end).map_err(|_| FirstSliceError::Limits)?,
    )
    .map_err(|_| FirstSliceError::Identity)?;
    let source = SourceRef::new(
        file.repository(),
        file.generation(),
        span,
        file.content_hash(),
        None,
    );
    contained_source(file, &source)
        .then_some(source)
        .ok_or(FirstSliceError::Identity)
}

fn related<'a>(
    file: &RustSourceInput,
    reference: &SourceRef,
    authored_evidence: &[&SourceRef],
    role: OccurrenceRole,
    syntax: &str,
    sites: &RoleSites<'a>,
) -> Option<&'a OccurrenceRecord> {
    let site = *sites.get(&(reference.span(), role))?.as_ref()?;
    (site.source == *reference
        && site.syntax_kind == syntax
        && site
            .evidence
            .source
            .as_ref()
            .is_some_and(|evidence| authored_evidence.contains(&evidence))
        && site.syntactic_text_hash == content_hash(physical_text(reference, &file.snapshot)?))
    .then_some(site)
}

struct Context<'a> {
    declarations: BTreeMap<SymbolId, &'a EntityRecord>,
    initializers: BTreeMap<(SymbolId, SourceSpan), Option<&'a EntityRecord>>,
    sites: RoleSites<'a>,
    snapshots: BTreeMap<FileId, &'a RustSourceInput>,
    outgoing: BTreeSet<FactId>,
    gaps: BTreeMap<(SourceSpan, FactId), Vec<&'a SkippedRegion>>,
}

struct Declaration<'a> {
    load: &'a LoadingSite,
    name: &'a NativeClassicScriptName,
}

struct Replacement {
    removed: NormalizedIrDocument,
    added: NormalizedIrDocument,
}

impl Context<'_> {
    fn apply(
        &self,
        prefix: &[&LoadingSite],
        name: &str,
        use_site: &NativeClassicScriptName,
        consumer: &LoadingSite,
        declaration: &Declaration<'_>,
        change: &mut Replacement,
    ) -> Result<(), FirstSliceError> {
        let NameKind::DirectVariable {
            declaration: declaration_range,
            ordinary_initializer,
        } = &declaration.name.kind
        else {
            return Ok(());
        };
        let provider = declaration.load;
        let origin = physical(&provider.script, &declaration.name.token)?;
        let extent = physical(&provider.script, declaration_range)?;
        // A project Definition may cite the full declarator for the written token.
        let Some(definition) = related(
            self.snapshots[&origin.span().file()],
            &origin,
            &[&origin, &extent],
            OccurrenceRole::Definition,
            "javascript.identifier.definition",
            &self.sites,
        ) else {
            return Ok(());
        };
        let OccurrenceTarget::Resolved { symbol: binding } = definition.target else {
            return Ok(());
        };
        let Some(declaration) = self.declarations.get(&binding).filter(|declaration| {
            declaration.canonical_name == name
                && matches!(
                    declaration.kind,
                    EntityKind::Variable | EntityKind::Constant
                )
                && declaration.evidence.source.as_ref() == Some(&extent)
                && !declaration.flags.contains(&EntityFlag::Synthetic)
        }) else {
            return Ok(());
        };
        let source = physical(&consumer.script, &use_site.token)?;
        let (operation, construct) = match &use_site.kind {
            NameKind::Constructor { operation } => (operation, true),
            NameKind::Receiver { operation } => (operation, false),
            _ => return Ok(()),
        };
        let operation = physical(&consumer.script, operation)?;
        let mut roles = vec![
            (
                OccurrenceRole::Reference,
                "javascript.identifier.reference",
                &source,
                binding,
                RelationPredicate::RefersTo,
            ),
            (
                OccurrenceRole::Read,
                "javascript.value_load_identifier.reference",
                &operation,
                binding,
                RelationPredicate::Reads,
            ),
        ];
        let mut initializer = None;
        if construct && let Some(body) = ordinary_initializer {
            let body = physical(&provider.script, body)?;
            if let Some(Some(callable)) = self.initializers.get(&(binding, body.span()))
                && callable.evidence.source.as_ref() == Some(&body)
            {
                initializer = Some(body);
                roles.push((
                    OccurrenceRole::CallSite,
                    "javascript.unproved_constructor.call",
                    &source,
                    callable.id,
                    RelationPredicate::Calls,
                ));
            }
        }
        let mut inputs = BTreeSet::from([consumer.host.clone()]);
        let mut evidence = BTreeSet::from([source.clone(), operation.clone(), origin, extent]);
        let mut parents = BTreeSet::from([
            FactRef::Entity(declaration.id),
            FactRef::Fact(definition.id),
        ]);
        for site in prefix.iter().copied().chain([consumer]) {
            inputs.insert(site.script.clone());
            evidence.insert(site.path.clone());
            parents.extend([FactRef::Entity(site.element), FactRef::Fact(site.path_fact)]);
        }
        let input_sources = inputs.into_iter().collect::<Vec<_>>();
        for (role, syntax, physical_operation, target, predicate) in roles {
            let Some(site) = related(
                self.snapshots[&source.span().file()],
                &source,
                &[physical_operation],
                role,
                syntax,
                &self.sites,
            ) else {
                continue;
            };
            if !matches!(site.target, OccurrenceTarget::Unresolved { .. })
                || self.outgoing.contains(&site.id)
            {
                continue;
            }
            let mut derivation = parents.clone();
            let mut evidence_sources = evidence.clone();
            derivation.insert(FactRef::Fact(site.provenance));
            derivation.insert(FactRef::Entity(target));
            if role == OccurrenceRole::CallSite {
                evidence_sources.extend(initializer.iter().cloned());
            }
            let context = first_slice_build_context();
            let mut provenance = ProvenanceRecord {
                id: FactId::from_bytes([0; 20]),
                repository: change.added.repository,
                generation: change.added.generation,
                producer_kind: ProducerKind::Rule,
                producer: ProducerIdentity::new(PRODUCER, "1", context)
                    .map_err(|_| FirstSliceError::Identity)?,
                binary_digest: content_hash(RULE.as_bytes()),
                frontend_version: None,
                language: "javascript".into(),
                tier: AnalysisTier::TierD,
                build_context: BuildContextIdentity::new(context),
                input_sources: input_sources.clone(),
                evidence_sources: evidence_sources.into_iter().collect(),
                derivation_parents: derivation.into_iter().collect(),
                rule: Some(RULE.to_owned()),
            };
            provenance.id =
                derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
            let mut occurrence = site.clone();
            occurrence.target = OccurrenceTarget::Resolved { symbol: target };
            occurrence.provenance = provenance.id;
            if role == OccurrenceRole::CallSite {
                occurrence.syntax_kind = "javascript.classic_script_constructor.call".to_owned();
            }
            occurrence.id = rootlight_ir::derive_occurrence_record_id(&occurrence)
                .map_err(|_| FirstSliceError::Identity)?;
            let mut relation = RelationRecord {
                id: FactId::from_bytes([0; 20]),
                repository: occurrence.repository,
                generation: occurrence.generation,
                subject: RelationEndpoint::Occurrence(occurrence.id),
                predicate,
                object: RelationEndpoint::Entity(target),
                confidence: occurrence.confidence,
                evidence_kind: EvidenceKind::Derived,
                provenance: provenance.id,
                evidence: occurrence.evidence.clone(),
            };
            relation.id =
                derive_relation_record_id(&relation).map_err(|_| FirstSliceError::Identity)?;
            if role == OccurrenceRole::CallSite {
                change.removed.skipped_regions.extend(
                    self.gaps
                        .get(&(site.source.span(), site.provenance))
                        .into_iter()
                        .flatten()
                        .map(|gap| (*gap).clone()),
                );
            }
            change.removed.occurrences.push(site.clone());
            change.added.occurrences.push(occurrence);
            change.added.relations.push(relation);
            change.added.provenance.push(provenance);
        }
        Ok(())
    }
}

pub(super) fn bind(
    document: &mut NormalizedIrDocument,
    pages: &[Vec<Option<LoadingSite>>],
    sources: &[RustSourceInput],
    limits: &IrLimits,
    parse: &mut impl FnMut(
        &RustSourceInput,
    ) -> Result<Option<NativeClassicScriptNames>, FirstSliceError>,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    let mut page_counts = BTreeMap::<FileId, usize>::new();
    for site in pages.iter().flatten().flatten() {
        check_cancellation(cancellation)?;
        *page_counts.entry(site.script.span().file()).or_default() += 1;
    }
    let prefixes = pages
        .iter()
        .map(|page| classic_prefix(page).collect::<Vec<_>>())
        .filter(|prefix| prefix.len() >= 2)
        .collect::<Vec<_>>();
    let wanted = prefixes
        .iter()
        .flatten()
        .map(|site| site.script.span().file())
        .collect::<BTreeSet<_>>();
    if wanted.is_empty() {
        return Ok(());
    }
    let snapshots = sources
        .iter()
        .filter(|input| wanted.contains(&input.snapshot.file()))
        .map(|input| (input.snapshot.file(), input))
        .collect::<BTreeMap<_, _>>();
    let mut parsed = BTreeMap::new();
    for (&id, input) in &snapshots {
        check_cancellation(cancellation)?;
        if let Some(names) = parse(input)? {
            parsed.insert(id, names);
        }
    }
    let mut context = Context {
        declarations: BTreeMap::new(),
        initializers: BTreeMap::new(),
        sites: BTreeMap::new(),
        snapshots,
        outgoing: BTreeSet::new(),
        gaps: BTreeMap::new(),
    };
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if entity.language != "javascript"
            || !entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| wanted.contains(&source.span().file()))
        {
            continue;
        }
        if matches!(entity.kind, EntityKind::Variable | EntityKind::Constant) {
            context.declarations.insert(entity.id, entity);
        }
        if entity.kind == EntityKind::Function
            && entity.canonical_name == "<anonymous>"
            && let Some(ContainerRef::Entity(owner)) = entity.container
            && let Some(source) = entity.evidence.source.as_ref()
        {
            context
                .initializers
                .entry((owner, source.span()))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(entity));
        }
    }
    let mut watched = BTreeSet::new();
    for site in &document.occurrences {
        check_cancellation(cancellation)?;
        if wanted.contains(&site.file)
            && matches!(
                site.role,
                OccurrenceRole::Definition
                    | OccurrenceRole::Reference
                    | OccurrenceRole::Read
                    | OccurrenceRole::CallSite
            )
        {
            watched.insert(site.id);
            context
                .sites
                .entry((site.source.span(), site.role))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(site));
        }
    }
    for relation in &document.relations {
        check_cancellation(cancellation)?;
        if let RelationEndpoint::Occurrence(site) = relation.subject
            && watched.contains(&site)
        {
            context.outgoing.insert(site);
        }
    }
    for gap in &document.skipped_regions {
        check_cancellation(cancellation)?;
        if wanted.contains(&gap.source.span().file())
            && gap.domain == IrFactDomain::Relations
            && gap.detail == "ecmascript-constructor-binding-and-dispatch-unavailable"
            && gap.evidence.source.as_ref() == Some(&gap.source)
        {
            context
                .gaps
                .entry((gap.source.span(), gap.provenance))
                .or_default()
                .push(gap);
        }
    }
    let empty = || {
        let mut part = NormalizedIrDocument::empty(document.repository, document.generation);
        part.version = document.version;
        part
    };
    let mut change = Replacement {
        removed: empty(),
        added: empty(),
    };
    for prefix in prefixes {
        let mut globals = BTreeMap::<&str, Option<Declaration<'_>>>::new();
        for (index, &consumer) in prefix.iter().enumerate() {
            check_cancellation(cancellation)?;
            let file = consumer.script.span().file();
            let Some(script) = parsed.get(&file) else {
                break;
            };
            for (name, names) in &script.names {
                check_cancellation(cancellation)?;
                if page_counts[&file] == 1
                    && let Some(Some(declaration)) = globals.get(name.as_str())
                    && names.iter().all(|name| {
                        matches!(
                            name.kind,
                            NameKind::Receiver { .. } | NameKind::Constructor { .. }
                        )
                    })
                {
                    for site in names {
                        check_cancellation(cancellation)?;
                        context.apply(
                            &prefix[..index],
                            name,
                            site,
                            consumer,
                            declaration,
                            &mut change,
                        )?;
                    }
                }
                let declaration = match names.as_slice() {
                    [name] if matches!(name.kind, NameKind::DirectVariable { .. }) => {
                        Some(Declaration {
                            load: consumer,
                            name,
                        })
                    }
                    _ => None,
                };
                globals
                    .entry(name)
                    .and_modify(|previous| *previous = None)
                    .or_insert(declaration);
            }
        }
    }
    if change.removed.occurrences.is_empty() {
        return Ok(());
    }
    supplemental_module_occurrences::RepairPlan::compiler_names(change.removed, change.added)
        .admit_generation(document, limits, cancellation)?
        .commit(cancellation)
}
