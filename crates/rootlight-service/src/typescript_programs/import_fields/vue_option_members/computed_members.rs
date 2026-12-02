//! Projects authored computed registrations through a reviewed subclass constructor.

use super::{
    subclasses::{ExtensionFactory, Roots},
    *,
};
use crate::typescript_value_bindings::referenced_facts;
use rootlight_adapter_treesitter::{TypeScriptComputedIteration, TypeScriptValueImport};
use rootlight_adapters::{ProjectModuleResolution, SemanticProjectLanguage};

const RULE: &str = "typescript.reviewed-vue-computed-registration/1";

struct Frame<'a> {
    sites: BTreeMap<(SourceSpan, OccurrenceRole), Option<&'a OccurrenceRecord>>,
    entities: BTreeMap<SymbolId, &'a EntityRecord>,
    callables: BTreeMap<SourceSpan, Option<&'a EntityRecord>>,
    edges: BTreeMap<FactId, Option<&'a RelationRecord>>,
    producers: BTreeMap<FactId, &'a ProvenanceRecord>,
}

impl<'a> Frame<'a> {
    fn new(
        document: &'a NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut frame = Self {
            sites: BTreeMap::new(),
            entities: BTreeMap::new(),
            callables: BTreeMap::new(),
            edges: BTreeMap::new(),
            producers: document
                .provenance
                .iter()
                .map(|row| (row.id, row))
                .collect(),
        };
        for site in &document.occurrences {
            check_cancellation(cancellation)?;
            if matches!(
                site.role,
                OccurrenceRole::Read
                    | OccurrenceRole::Reference
                    | OccurrenceRole::Definition
                    | OccurrenceRole::CallSite
            ) {
                insert(&mut frame.sites, (site.source.span(), site.role), site);
            }
        }
        for entity in &document.entities {
            check_cancellation(cancellation)?;
            frame.entities.insert(entity.id, entity);
            if entity.language == "typescript"
                && entity.kind == EntityKind::Closure
                && let Some(source) = &entity.evidence.source
            {
                insert(&mut frame.callables, source.span(), entity);
            }
        }
        for edge in &document.relations {
            check_cancellation(cancellation)?;
            if let RelationEndpoint::Occurrence(site) = edge.subject {
                insert(&mut frame.edges, site, edge);
            }
        }
        Ok(frame)
    }

    fn site(&self, source: &SourceRef, role: OccurrenceRole) -> Option<&'a OccurrenceRecord> {
        let site = self.sites.get(&(source.span(), role)).copied().flatten()?;
        (site.source == *source).then_some(site)
    }

    fn bound(
        &self,
        site: &OccurrenceRecord,
        predicate: RelationPredicate,
    ) -> Option<&'a EntityRecord> {
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            return None;
        };
        let edge = self.edges.get(&site.id).copied().flatten()?;
        (edge.object == RelationEndpoint::Entity(symbol)
            && edge.predicate == predicate
            && edge.evidence.source == site.evidence.source)
            .then(|| self.entities.get(&symbol).copied())
            .flatten()
    }

    fn read(
        &self,
        source: &SourceRef,
        expected: EntityKind,
    ) -> Option<(&'a OccurrenceRecord, &'a EntityRecord)> {
        let site = self.site(source, OccurrenceRole::Read)?;
        let target = self.bound(site, RelationPredicate::Reads)?;
        (target.kind == expected && target.language == "typescript").then_some((site, target))
    }
}

struct Routes<'a, 'source> {
    roots: &'a Roots<'a, 'source>,
    originals: &'a [RustSourceInput],
    resolution: ProjectModuleResolution,
}

impl Routes<'_, '_> {
    fn native_source(&self, reference: &SourceRef) -> Option<Source<'_>> {
        let input = self
            .originals
            .iter()
            .find(|row| row.snapshot.file() == reference.span().file())?;
        let text = std::str::from_utf8(input.snapshot.content()).ok()?;
        let end = u64::try_from(text.len()).ok()?;
        if input.snapshot.content_hash() != reference.content_hash()
            || reference.span().end_byte() > end
        {
            return None;
        }
        let span = SourceSpan::new(reference.span().file(), 0, end).ok()?;
        Some(Source {
            snapshot: &input.snapshot,
            text,
            offsets: None,
            full: SourceRef::new(
                reference.repository(),
                reference.generation(),
                span,
                reference.content_hash(),
                None,
            ),
        })
    }

    fn list<'a>(
        &self,
        frame: &Frame<'a>,
        receiver: &SourceRef,
        syntax: &mut prototype_fields::Syntax,
        budget: &mut usize,
    ) -> Result<Option<(&'a OccurrenceRecord, &'a EntityRecord)>, FirstSliceError> {
        let Some(reference) = frame.site(receiver, OccurrenceRole::Reference) else {
            return Ok(None);
        };
        if let Some(target) = frame.bound(reference, RelationPredicate::RefersTo) {
            return Ok(
                (target.language == "typescript" && target.kind == EntityKind::Variable)
                    .then_some((reference, target)),
            );
        }
        if !matches!(reference.target, OccurrenceTarget::Unresolved { .. }) {
            return Ok(None);
        }
        let Some((use_site, import)) = frame.read(receiver, EntityKind::Import) else {
            return Ok(None);
        };
        let Some(source) = import
            .evidence
            .source
            .as_ref()
            .and_then(|ref_| self.native_source(ref_))
        else {
            return Ok(None);
        };
        let Some(tree) =
            syntax.tree(&source, self.roots.routes, budget, self.roots.cancellation)?
        else {
            return Ok(None);
        };
        let Some(TypeScriptValueImport::Named { name, statement }) = import
            .evidence
            .source
            .as_ref()
            .and_then(|reference| tree.import_binding(reference.span()))
        else {
            return Ok(None);
        };
        let Some((_, inventory)) = self.roots.routes.get(&statement.file()) else {
            return Ok(None);
        };
        let mut routes = inventory
            .authored_exports()
            .iter()
            .filter(|route| route.import == Some(statement));
        let (Some(route), None) = (routes.next(), routes.next()) else {
            return Ok(None);
        };
        let Some(written) = usize::try_from(name.start_byte())
            .ok()
            .zip(usize::try_from(name.end_byte()).ok())
            .and_then(|(start, end)| source.text.get(start..end))
        else {
            return Ok(None);
        };
        let resolved = self.resolution.typescript_native_targets(
            source.snapshot.path().as_str(),
            route.module,
            self.originals
                .iter()
                .filter(|row| self.roots.routes.contains_key(&row.snapshot.file()))
                .map(|row| (row.snapshot.file(), row.snapshot.path().as_str())),
            || {
                check_cancellation(self.roots.cancellation)?;
                *budget = budget
                    .checked_sub(self.originals.len())
                    .ok_or(FirstSliceError::Limits)?;
                Ok(())
            },
        );
        let target = match resolved {
            Ok(ids) if matches!(ids.as_slice(), [id] if *id != statement.file()) => ids[0],
            Ok(_) | Err(FirstSliceError::Limits) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut matching = None;
        for entity in frame.entities.values().copied().filter(|entity| {
            entity.kind == EntityKind::Variable
                && entity.language == "typescript"
                && entity.canonical_name == written
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|s| s.span().file() == target)
        }) {
            check_cancellation(self.roots.cancellation)?;
            let Some(declaration) = entity.evidence.source.as_ref() else {
                continue;
            };
            let Some(snapshot) = self.native_source(declaration) else {
                continue;
            };
            let Some(tree) = syntax.tree(
                &snapshot,
                self.roots.routes,
                budget,
                self.roots.cancellation,
            )?
            else {
                continue;
            };
            if tree.directly_exported_const(declaration.span())
                && matching.replace(entity).is_some()
            {
                return Ok(None);
            }
        }
        Ok(matching.map(|entity| (use_site, entity)))
    }

    fn keys(
        &self,
        source: &SourceRef,
        syntax: &mut prototype_fields::Syntax,
        budget: &mut usize,
    ) -> Result<Option<BTreeSet<String>>, FirstSliceError> {
        let Some(source_details) = self.native_source(source) else {
            return Ok(None);
        };
        let Some(tree) = syntax.tree(
            &source_details,
            self.roots.routes,
            budget,
            self.roots.cancellation,
        )?
        else {
            return Ok(None);
        };
        tree.const_iteration_keys(
            source.span(),
            source_details.snapshot.content(),
            budget,
            self.roots.cancellation,
        )
        .map_err(|_| {
            current_cancellation(self.roots.cancellation).unwrap_or(FirstSliceError::Adapter)
        })
    }

    fn subclass_iterable(
        &self,
        extension: &ExtensionFactory,
        syntax: &mut prototype_fields::Syntax,
        budget: &mut usize,
    ) -> Result<Option<(SourceRef, SourceRef)>, FirstSliceError> {
        let mut result = None;
        for witness in &extension.evidence {
            let Some(source) = self
                .roots
                .sources
                .values()
                .find(|source| source.snapshot.file() == witness.span().file())
            else {
                continue;
            };
            let Some(tree) =
                syntax.tree(source, self.roots.routes, budget, self.roots.cancellation)?
            else {
                continue;
            };
            let resolved = tree
                .computed_subclass_copy(
                    witness.span(),
                    source.snapshot.content(),
                    budget,
                    self.roots.cancellation,
                )
                .map_err(|_| {
                    current_cancellation(self.roots.cancellation)
                        .unwrap_or(FirstSliceError::Adapter)
                })?;
            if let Some(copy) = resolved.and_then(|row| {
                Some((
                    prototype_fields::from_span(source, row.iterable)?,
                    prototype_fields::from_span(source, row.assignment)?,
                ))
            }) && result.replace(copy).is_some()
            {
                return Ok(None);
            }
        }
        Ok(result)
    }
}

struct Use<'a> {
    call: &'a OccurrenceRecord,
    array: &'a EntityRecord,
    receiver: &'a OccurrenceRecord,
    selector: &'a OccurrenceRecord,
    iterable: &'a OccurrenceRecord,
    extension: SourceRef,
    root: SourceRef,
}

fn qualify_use<'a>(
    frame: &Frame<'a>,
    source: &Source<'_>,
    tree: &rootlight_adapter_treesitter::TypeScriptValueSyntax,
    call: &'a OccurrenceRecord,
    read: TypeScriptComputedIteration,
) -> Option<Use<'a>> {
    let at = |span| prototype_fields::from_span(source, span);
    let (receiver, instance) = frame.read(&at(read.receiver)?, EntityKind::Variable)?;
    let (selector, parameter) = frame.read(&at(read.key)?, EntityKind::Parameter)?;
    if parameter.evidence.source.as_ref() != at(read.parameter).as_ref() {
        return None;
    }
    let (iterable, array) = frame.read(&at(read.iterable)?, EntityKind::Variable)?;
    let instance = instance.evidence.source.as_ref()?.span();
    let (extension, root) = tree.const_subclass_factory(instance, source.snapshot.content())?;
    Some(Use {
        call,
        array,
        receiver,
        selector,
        iterable,
        extension: at(extension)?,
        root: at(root)?,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the reviewed input, projection budget, and transaction are independent"
)]
pub(super) fn project(
    document: &mut NormalizedIrDocument,
    by_file: &BTreeMap<FileId, &Source<'_>>,
    hosts: &BTreeMap<FileId, Vec<&Host<'_>>>,
    roots: &Roots<'_, '_>,
    originals: &[RustSourceInput],
    syntax: &mut prototype_fields::Syntax,
    budget: &mut usize,
    reviewed: &ReviewedVueCompilerExecution,
    policy: (FactId, &IrLimits),
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    let cancellation = roots.cancellation;
    let (compiler, limits) = policy;
    let mut admitted = Vec::new();
    for call in &document.occurrences {
        check_cancellation(cancellation)?;
        if call.role != OccurrenceRole::CallSite
            || call.syntax_kind != "typescript.unproved_invocation.call"
            || !call.evidence.derivation.is_empty()
            || !matches!(call.target, OccurrenceTarget::Unresolved { .. })
        {
            continue;
        }
        let Some(source) = by_file.get(&call.file).copied() else {
            continue;
        };
        let Some(tree) = syntax.tree(source, roots.routes, budget, cancellation)? else {
            continue;
        };
        let read = tree
            .computed_iteration_call(
                call.source.span(),
                source.snapshot.content(),
                budget,
                cancellation,
            )
            .map_err(|_| current_cancellation(cancellation).unwrap_or(FirstSliceError::Adapter))?;
        if let Some(read) = read {
            admitted.push((call, source, read));
        }
    }
    if admitted.is_empty() {
        return Ok(());
    }
    let frame = Frame::new(document, cancellation)?;
    let manifest = project_context_manifest("typescript", reviewed.context().bundle, originals)?;
    let resolution =
        ProjectModuleResolution::from_manifest(&manifest, SemanticProjectLanguage::TypeScript);
    let routes = Routes {
        roots,
        originals,
        resolution,
    };
    let occupied = referenced_facts(document, cancellation)?;
    let mut added = NormalizedIrDocument::empty(document.repository, document.generation);
    let mut removed = NormalizedIrDocument::empty(document.repository, document.generation);
    added.version = document.version;
    removed.version = document.version;
    for (call, source, read) in admitted {
        check_cancellation(cancellation)?;
        if occupied.contains(&call.id)
            || frame.site(&call.source, call.role) != Some(call)
            || frame.edges.contains_key(&call.id)
        {
            continue;
        }
        let Some(tree) = syntax.tree(source, roots.routes, budget, cancellation)? else {
            continue;
        };
        let Some(operand) = qualify_use(&frame, source, tree, call, read) else {
            continue;
        };
        let Some(array) = operand.array.evidence.source.as_ref() else {
            continue;
        };
        let Some(wanted) = routes.keys(array, syntax, budget)? else {
            continue;
        };
        let Some((root_read, root)) = frame.read(&operand.root, EntityKind::Import) else {
            continue;
        };
        let mut found = None;
        for host in hosts.get(&call.file).into_iter().flatten() {
            check_cancellation(cancellation)?;
            let Some(extension) = roots.find(host, syntax, budget)? else {
                continue;
            };
            if root.evidence.source.as_ref() != Some(&extension.import) {
                continue;
            }
            let Some(constructor) = frame.site(&host.call, OccurrenceRole::CallSite) else {
                continue;
            };
            let Some(proof) = frame.producers.get(&constructor.provenance) else {
                continue;
            };
            if constructor.syntax_kind != "typescript.configured_constructor.call"
                || proof.rule.as_deref() != Some(CONSTRUCTION)
                || !proof.derivation_parents.contains(&FactRef::Fact(compiler))
            {
                continue;
            }
            let Some(installation) = roots.computed_installation(host, syntax, budget)? else {
                continue;
            };
            found = Some((extension, installation, constructor, *proof));
            break;
        }
        let Some((extension, installation, constructor, proof)) = found else {
            continue;
        };
        let Some((copied, assignment)) = routes.subclass_iterable(&extension, syntax, budget)?
        else {
            continue;
        };
        let Some((source_read, origin)) =
            routes.list(&frame, &installation.iterable, syntax, budget)?
        else {
            continue;
        };
        let Some((copy_read, copy_origin)) = routes.list(&frame, &copied, syntax, budget)? else {
            continue;
        };
        if origin.id != copy_origin.id {
            continue;
        }
        let Some(shared) = origin.evidence.source.as_ref() else {
            continue;
        };
        let Some(registered) = routes.keys(shared, syntax, budget)? else {
            continue;
        };
        if !wanted.is_subset(&registered) {
            continue;
        }
        let Some(target) = frame
            .callables
            .get(&installation.body.span())
            .copied()
            .flatten()
            .filter(|entity| entity.evidence.source.as_ref() == Some(&installation.body))
        else {
            continue;
        };
        let mut inputs = proof.input_sources.clone();
        inputs.extend(extension.inputs);
        inputs.extend(installation.sources);
        inputs.extend(
            reviewed
                .endpoints()
                .iter()
                .map(|endpoint| endpoint.source.clone()),
        );
        let mut evidence = extension.evidence;
        evidence.extend(installation.evidence);
        evidence.extend([
            operand.extension,
            operand.root,
            call.source.clone(),
            array.clone(),
            shared.clone(),
            assignment,
            installation.body,
            copy_read.source.clone(),
            source_read.source.clone(),
            operand.selector.source.clone(),
            operand.receiver.source.clone(),
            operand.iterable.source.clone(),
        ]);
        inputs.sort_unstable();
        inputs.dedup();
        evidence.sort_unstable();
        evidence.dedup();
        let mut parents = [
            constructor.id,
            root_read.id,
            operand.selector.id,
            operand.receiver.id,
            operand.iterable.id,
            source_read.id,
            copy_read.id,
        ]
        .into_iter()
        .map(FactRef::Fact)
        .collect::<Vec<_>>();
        parents.extend([
            FactRef::Entity(target.id),
            FactRef::Entity(operand.array.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        let mut provenance = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new(
                "rootlight-vue-computed-registration",
                "1",
                proof.build_context.digest(),
            )
            .map_err(|_| FirstSliceError::Identity)?,
            binary_digest: reviewed.context().bundle,
            frontend_version: proof.frontend_version.clone(),
            language: "typescript".into(),
            tier: AnalysisTier::TierB,
            build_context: proof.build_context,
            input_sources: inputs,
            evidence_sources: evidence,
            derivation_parents: parents,
            rule: Some(RULE.into()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
        prototype_fields::replace_site(
            &mut added,
            &mut removed,
            operand.call,
            &[target.id],
            provenance.id,
            RelationPredicate::DispatchCandidate,
            CoverageStatus::Unknown,
        )?;
        added.provenance.push(provenance);
    }
    super::super::commit_projection(document, removed, added, limits, cancellation, admission)
}
