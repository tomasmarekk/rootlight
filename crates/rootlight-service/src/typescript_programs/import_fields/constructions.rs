//! Relate the validated construction route to a native runtime declaration and the written CallSite.
use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptProgramDefaultFunctionRoute, TypeScriptProgramDefaultFunctionSite,
    TypeScriptProgramDirectImportedClassConstruction,
};

pub(super) enum Witness<'a> {
    Class(&'a TypeScriptProgramDirectImportedClassConstruction),
    Function(
        &'a TypeScriptProgramDefaultFunctionSite,
        &'a TypeScriptProgramDefaultFunctionRoute,
    ),
}

pub(super) fn witnesses<'a>(
    packet: &'a TypeScriptProgramResult,
    cancel: &Cancellation,
) -> Result<Vec<Witness<'a>>, FirstSliceError> {
    let mut rows = BTreeMap::new();
    for program in &packet.programs {
        for row in program.direct_imported_class_constructions.iter().flatten() {
            check_cancellation(cancel)?;
            rows.entry((row.source.as_str(), row.callee.start))
                .and_modify(|item| {
                    if matches!(item, Some(Witness::Function(..))) {
                        *item = None;
                    }
                })
                .or_insert(Some(Witness::Class(row)));
        }
        if let Some(section) = &program.default_function_constructions {
            for row in &section.sites {
                check_cancellation(cancel)?;
                let route = section
                    .routes
                    .get(row.route)
                    .ok_or(FirstSliceError::Identity)?;
                rows.entry((row.source.as_str(), row.callee.start))
                    .and_modify(|item| {
                        if matches!(item, Some(Witness::Class(_))) {
                            *item = None;
                        }
                    })
                    .or_insert(Some(Witness::Function(row, route)));
            }
        }
    }
    Ok(rows.into_values().flatten().collect())
}

impl Witness<'_> {
    fn ranges(&self, mut select: impl FnMut(&str, TypeScriptProgramRange)) {
        match self {
            Self::Class(row) => {
                for hop in &row.reexports {
                    for r in [hop.statement, hop.module_literal, hop.public, hop.remote] {
                        select(&hop.path, r);
                    }
                }
                for r in [row.construction, row.callee, row.import.statement] {
                    select(&row.source, r);
                }
                for r in [
                    row.target.declaration,
                    row.target.name,
                    row.target.constructor,
                    row.target.body,
                ] {
                    select(&row.target.path, r);
                }
            }
            Self::Function(row, route) => {
                for r in [row.construction, row.callee, row.import.statement] {
                    select(&row.source, r);
                }
                for hop in &route.hops {
                    select(&hop.path, hop.assignment);
                    if let Some(binding) = &hop.import {
                        select(&hop.path, binding.statement);
                    }
                }
                for r in [
                    route.target.declaration,
                    route.target.definition,
                    route.target.body,
                ] {
                    select(&route.target.path, r);
                }
            }
        }
    }
    pub(super) fn boundaries(&self, points: &mut BTreeMap<String, BTreeSet<usize>>) {
        self.ranges(|p, r| {
            if let Some(path) = p.strip_prefix(PROJECT) {
                points
                    .entry(path.to_owned())
                    .or_default()
                    .extend([r.start, r.end]);
            }
        });
    }
    pub(super) fn site(&self, sources: &BTreeMap<&str, Source<'_>>) -> Option<Construction> {
        let get = |p: &str| sources.get(p.strip_prefix(PROJECT)?);
        let (consumer, leaf, callee, written, definition, decl, method) = match self {
            Self::Class(row) => (
                get(&row.source)?,
                get(&row.target.path)?,
                row.callee,
                row.construction,
                row.target.name,
                row.target.declaration,
                Some(row.target.constructor),
            ),
            Self::Function(row, route) => (
                get(&row.source)?,
                get(&route.target.path)?,
                row.callee,
                row.construction,
                route.target.definition,
                route.target.declaration,
                None,
            ),
        };
        let mut inputs = vec![];
        let mut evidence = vec![];
        let mut complete = true;
        self.ranges(|p, r| {
            if let Some((full, at)) =
                get(p).and_then(|source| Some((source.full.clone(), source.reference(r)?)))
            {
                inputs.push(full);
                evidence.push(at);
            } else {
                complete = false;
            }
        });
        if !complete {
            return None;
        }
        inputs.sort_unstable();
        inputs.dedup();
        evidence.sort_unstable();
        evidence.dedup();
        let name = leaf.text.get(definition.start..definition.end)?.to_owned();
        let declaration = if method.is_some() {
            let prefix = leaf.text.get(decl.start..definition.start)?;
            let class = prefix.find("class")?;
            if !prefix[..class]
                .split_whitespace()
                .all(|s| matches!(s, "export" | "default"))
                || prefix[class..].trim() != "class"
            {
                return None;
            }
            // The native class extent starts at the class keyword, after the verified exported modifiers.
            let mut adjusted = leaf.reference(decl)?;
            let start = adjusted.span().start_byte().checked_add(
                u64::try_from(if leaf.offsets.is_some() {
                    class.checked_mul(2)?
                } else {
                    class
                })
                .ok()?,
            )?;
            adjusted = SourceRef::new(
                adjusted.repository(),
                adjusted.generation(),
                SourceSpan::new(adjusted.span().file(), start, adjusted.span().end_byte()).ok()?,
                adjusted.content_hash(),
                None,
            );
            adjusted
        } else {
            leaf.reference(decl)?
        };
        let method = match method {
            Some(r) => Some(leaf.reference(r)?),
            None => None,
        };
        Some(Construction {
            consumer: consumer.full.clone(),
            leaf: leaf.full.clone(),
            call: consumer.reference(callee)?,
            written: consumer.reference(written)?,
            spelling: consumer.text.get(callee.start..callee.end)?.to_owned(),
            declaration,
            definition: leaf.reference(definition)?,
            method,
            name,
            inputs,
            evidence,
        })
    }
}

pub(super) struct Construction {
    pub consumer: SourceRef,
    pub leaf: SourceRef,
    pub call: SourceRef,
    pub written: SourceRef,
    spelling: String,
    pub declaration: SourceRef,
    pub definition: SourceRef,
    pub method: Option<SourceRef>,
    name: String,
    pub inputs: Vec<SourceRef>,
    evidence: Vec<SourceRef>,
}

impl Construction {
    pub(super) fn append(
        &self,
        frame: &Frame<'_>,
        compiler: &ProvenanceRecord,
        response: FactId,
        removed: &mut NormalizedIrDocument,
        added: &mut NormalizedIrDocument,
    ) -> Result<(), FirstSliceError> {
        let Some((mut parents, native, gap, target)) = self.select(frame) else {
            return Ok(());
        };
        parents.extend([FactRef::Fact(compiler.id), FactRef::Fact(response)]);
        parents.sort_unstable();
        parents.dedup();
        let rule = if self.method.is_some() {
            "typescript.compiler-imported-class-construction/1"
        } else {
            "typescript.compiler-default-function-construction/1"
        };
        let mut producer = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: compiler.repository,
            generation: compiler.generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new(
                "rootlight-typescript-constructors",
                "1",
                compiler.build_context.digest(),
            )
            .map_err(|_| FirstSliceError::Identity)?,
            binary_digest: content_hash(rule.as_bytes()),
            frontend_version: None,
            language: "typescript".into(),
            tier: AnalysisTier::TierB,
            build_context: compiler.build_context,
            input_sources: self.inputs.clone(),
            evidence_sources: self.evidence.clone(),
            derivation_parents: parents,
            rule: Some(rule.into()),
        };
        producer.id =
            derive_provenance_record_id(&producer).map_err(|_| FirstSliceError::Identity)?;
        let mut bound = native.clone();
        bound.provenance = producer.id;
        bound.target = OccurrenceTarget::Resolved { symbol: target };
        bound.syntax_kind = "typescript.configured_constructor.call".into();
        bound.id = derive_occurrence_record_id(&bound).map_err(|_| FirstSliceError::Identity)?;
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: bound.repository,
            generation: bound.generation,
            subject: RelationEndpoint::Occurrence(bound.id),
            predicate: RelationPredicate::Calls,
            object: RelationEndpoint::Entity(target),
            confidence: bound.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: producer.id,
            evidence: bound.evidence.clone(),
        };
        edge.id = derive_relation_record_id(&edge).map_err(|_| FirstSliceError::Identity)?;
        if let Some(owner) = bound.enclosing
            && let Some(entity) = frame.callback_owners.get(&owner).copied().flatten()
            && let Some(source) = &entity.evidence.source
            && source.repository() == bound.repository
            && source.generation() == bound.generation
            && source.content_hash() == bound.source.content_hash()
            && source.span().file() == bound.file
            && source.span().start_byte() <= bound.source.span().start_byte()
            && source.span().end_byte() >= bound.source.span().end_byte()
        {
            added
                .relations
                .push(crate::ecmascript_argument_calls::caller_edge(
                    &edge, bound.id, owner,
                )?);
        }
        removed.skipped_regions.push(gap.clone());
        removed.occurrences.push(native.clone());
        added.occurrences.push(bound);
        added.relations.push(edge);
        added.provenance.push(producer);
        Ok(())
    }
    fn select<'a>(
        &self,
        frame: &Frame<'a>,
    ) -> Option<(
        Vec<FactRef>,
        &'a OccurrenceRecord,
        &'a SkippedRegion,
        SymbolId,
    )> {
        let mut parents = vec![];
        for full in &self.inputs {
            parents.push(FactRef::Fact(frame.native_file(full)?.provenance));
        }
        let leaf = frame.native_file(&self.leaf)?;
        let module = frame.modules.get(&leaf.id).copied().flatten()?;
        let kind = if self.method.is_some() {
            EntityKind::Class
        } else {
            EntityKind::Function
        };
        let target = frame
            .declarations
            .get(&(self.declaration.span(), kind, self.name.clone()))
            .copied()
            .flatten()?;
        let definition = frame
            .definitions
            .get(&self.definition.span())
            .copied()
            .flatten()?;
        let defines = frame.edges.get(&target.id).copied().flatten()?;
        let declares = frame.declares.get(&target.id).copied().flatten()?;
        if module.repository != leaf.repository
            || module.generation != leaf.generation
            || module.canonical_name != leaf.path
            || module.provenance != leaf.provenance
            || module.flags != [EntityFlag::Synthetic]
            || !physical(&module.evidence, &self.leaf)
            || target.repository != leaf.repository
            || target.generation != leaf.generation
            || target.provenance != leaf.provenance
            || target.container != Some(ContainerRef::Entity(module.id))
            || target.language != "typescript"
            || target.tier != AnalysisTier::TierB
            || target.flags.iter().any(|f| {
                matches!(
                    f,
                    EntityFlag::External | EntityFlag::Generated | EntityFlag::Synthetic
                )
            })
            || target.display_name != self.name
            || !physical(&target.evidence, &self.declaration)
            || definition.file != leaf.id
            || definition.source != self.definition
            || definition.target != (OccurrenceTarget::Resolved { symbol: target.id })
            || definition.enclosing != Some(target.id)
            || definition.syntactic_text_hash != content_hash(self.name.as_bytes())
            || !(definition.provenance == leaf.provenance
                || frame.parser_source(definition.provenance, &self.leaf))
            || !physical(&definition.evidence, &self.definition)
            || derive_occurrence_record_id(definition).ok() != Some(definition.id)
            || defines.subject != RelationEndpoint::Entity(target.id)
            || defines.object != RelationEndpoint::Occurrence(definition.id)
            || declares.subject != RelationEndpoint::Entity(module.id)
            || declares.object != RelationEndpoint::Entity(target.id)
            || [declares, defines].iter().any(|r| {
                r.repository != leaf.repository
                    || r.generation != leaf.generation
                    || (r.provenance != leaf.provenance
                        && !frame.parser_source(r.provenance, &self.leaf))
                    || r.evidence_kind != EvidenceKind::Syntax
                    || !physical(&r.evidence, &self.declaration)
                    || derive_relation_record_id(r).ok() != Some(r.id)
            })
        {
            return None;
        }
        parents.extend([
            FactRef::Entity(target.id),
            FactRef::Entity(module.id),
            FactRef::Fact(definition.id),
            FactRef::Fact(declares.id),
            FactRef::Fact(defines.id),
        ]);
        if let Some(extent) = &self.method {
            let method = frame
                .declarations
                .get(&(extent.span(), EntityKind::Method, "constructor".to_owned()))
                .copied()
                .flatten()?;
            if method.container != Some(ContainerRef::Entity(target.id))
                || method.provenance != leaf.provenance
                || !physical(&method.evidence, extent)
            {
                return None;
            }
            parents.push(FactRef::Entity(method.id));
        }
        let field = frame
            .roles
            .get(&(self.call.span(), OccurrenceRole::CallSite))
            .copied()
            .flatten()?;
        let gap = frame.gaps.get(&self.call.span()).copied().flatten()?;
        let spelling = content_hash(self.spelling.as_bytes());
        if field.source != self.call
            || field.file != self.consumer.span().file()
            || field.role != OccurrenceRole::CallSite
            || !frame.parser_source(field.provenance, &self.consumer)
            || field.syntax_kind != "typescript.unproved_constructor.call"
            || field.syntactic_text_hash != spelling
            || !matches!(&field.target,OccurrenceTarget::Unresolved{text_hash} if *text_hash==spelling)
            || !physical(&field.evidence, &self.call)
            || derive_occurrence_record_id(field).ok() != Some(field.id)
            || gap.detail != "ecmascript-constructor-binding-and-dispatch-unavailable"
            || gap.source != self.call
            || gap.provenance != field.provenance
            || gap.reason != SkippedRegionReason::UnsupportedConstruct
            || !physical(&gap.evidence, &self.call)
            || derive_skipped_region_id(gap).ok() != Some(gap.id)
            || frame.call_incidence.contains(&self.call.span())
            || frame.call_incidence.contains(&self.written.span())
        {
            return None;
        }
        parents.push(FactRef::Fact(field.provenance));
        Some((parents, field, gap, target.id))
    }
}
