//! Preserve authored references while joining admitted compiler declarations.
use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptProgramProjectTypeDeclaration as Declaration,
    TypeScriptProgramProjectTypeKind as Kind, TypeScriptProgramProjectTypeRole as Role,
    TypeScriptProgramProjectTypeUse as Use,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Evidence {
    ProjectType,
    AmbientCall,
    AmbientCallRead,
    LocalOverloadCall,
    AmbientReceiver,
}

impl Evidence {
    fn rule(self) -> &'static str {
        match self {
            Self::ProjectType => "typescript.compiler-project-type-reference/1",
            Self::AmbientCall => "typescript.compiler-project-ambient-call-reference/1",
            Self::AmbientCallRead => "typescript.compiler-project-ambient-call-read/1",
            Self::LocalOverloadCall => "typescript.compiler-local-overload-call/1",
            Self::AmbientReceiver => "typescript.compiler-ambient-receiver-value/1",
        }
    }

    fn producer(self) -> &'static str {
        match self {
            Self::ProjectType => "rootlight-typescript-type-references",
            Self::AmbientCall => "rootlight-typescript-ambient-call-references",
            Self::AmbientCallRead => "rootlight-typescript-ambient-call-reads",
            Self::LocalOverloadCall => "rootlight-typescript-local-overload-calls",
            Self::AmbientReceiver => "rootlight-typescript-ambient-receiver-values",
        }
    }

    fn predicate(self, role: OccurrenceRole) -> RelationPredicate {
        match (self, role) {
            (Self::LocalOverloadCall, _) => RelationPredicate::Calls,
            (Self::AmbientReceiver | Self::AmbientCallRead, OccurrenceRole::Read) => {
                RelationPredicate::Reads
            }
            _ => RelationPredicate::RefersTo,
        }
    }
}

pub(super) struct Witness<'a> {
    evidence: Evidence,
    role: OccurrenceRole,
    written: &'a Use,
    declarations: Vec<&'a Declaration>,
}

pub(super) fn witnesses<'a>(
    result: &'a TypeScriptProgramResult,
    cancel: &Cancellation,
) -> Result<Vec<Witness<'a>>, FirstSliceError> {
    let mut rows = BTreeMap::new();
    for program in &result.programs {
        for (evidence, section) in [
            (Evidence::ProjectType, &program.project_type_references),
            (
                Evidence::AmbientCall,
                &program.project_ambient_call_references,
            ),
            (
                Evidence::LocalOverloadCall,
                &program.project_local_overload_calls,
            ),
            (
                Evidence::AmbientReceiver,
                &program.project_ambient_receiver_reads,
            ),
        ] {
            let Some(section) = section else {
                continue;
            };
            for row in &section.uses {
                check_cancellation(cancel)?;
                let declarations = row
                    .targets
                    .iter()
                    .map(|index| {
                        section
                            .declarations
                            .get(*index as usize)
                            .ok_or(FirstSliceError::Identity)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let primary = occurrence_role(row.role);
                let roles = match evidence {
                    Evidence::AmbientCall | Evidence::AmbientReceiver => {
                        &[OccurrenceRole::Read, OccurrenceRole::Reference][..]
                    }
                    _ => std::slice::from_ref(&primary),
                };
                // The packet validator owns cross-profile coverage. Refuse conflicting
                // expanded declarations here even when the dictionary indexes differ.
                for &role in roles {
                    let evidence =
                        if evidence == Evidence::AmbientCall && role == OccurrenceRole::Read {
                            Evidence::AmbientCallRead
                        } else {
                            evidence
                        };
                    let key = (row.source.as_str(), row.site.start, row.site.end, role);
                    match rows.entry(key) {
                        std::collections::btree_map::Entry::Occupied(mut entry) => {
                            let old: &Option<Witness<'a>> = entry.get();
                            if old.as_ref().is_some_and(|old| {
                                old.evidence != evidence
                                    || old.written.spelling != row.spelling
                                    || old.declarations != declarations
                            }) {
                                entry.insert(None);
                            }
                        }
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(Some(Witness {
                                evidence,
                                role,
                                written: row,
                                declarations: declarations.clone(),
                            }));
                        }
                    }
                }
            }
        }
    }
    Ok(rows.into_values().flatten().collect())
}

fn occurrence_role(role: Role) -> OccurrenceRole {
    match role {
        Role::TypeUse => OccurrenceRole::TypeUse,
        Role::Reference => OccurrenceRole::Reference,
        Role::CallSite => OccurrenceRole::CallSite,
        Role::Read => OccurrenceRole::Read,
    }
}

fn declaration_kind(kind: Kind) -> EntityKind {
    match kind {
        Kind::Interface => EntityKind::Interface,
        Kind::TypeAlias => EntityKind::TypeAlias,
        Kind::TypeParameter => EntityKind::TypeParameter,
        Kind::Class => EntityKind::Class,
        Kind::Enum => EntityKind::Enum,
        Kind::Namespace => EntityKind::Namespace,
        Kind::Function => EntityKind::Function,
        Kind::Constant => EntityKind::Constant,
    }
}

impl Witness<'_> {
    pub(super) fn boundaries<'a>(&'a self, required: &mut BTreeMap<&'a str, BTreeSet<usize>>) {
        let mut add = |path: &'a str, span: TypeScriptProgramRange| {
            if let Some(path) = path.strip_prefix(PROJECT) {
                required
                    .entry(path)
                    .or_default()
                    .extend([span.start, span.end]);
            }
        };
        add(&self.written.source, self.written.site);
        for declaration in &self.declarations {
            add(&declaration.path, declaration.name);
            add(&declaration.path, declaration.full);
        }
    }

    pub(super) fn project<'a>(
        &'a self,
        sources: &BTreeMap<&str, Source<'_>>,
    ) -> Option<Reference<'a>> {
        let get = |path: &str| sources.get(path.strip_prefix(PROJECT)?);
        let source = get(&self.written.source)?;
        if self.written.site.start >= self.written.site.end {
            return None;
        }
        let site = source.reference(self.written.site)?;
        let targets = self
            .declarations
            .iter()
            .map(|target| {
                let record = get(&target.path)?;
                let extent = record.reference(target.full)?;
                let name = record.reference(target.name)?;
                contains(extent.span(), name.span()).then_some(Target {
                    source: record.full.clone(),
                    extent,
                    name,
                    kind: declaration_kind(target.kind),
                    spelling: &target.spelling,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        (!targets.is_empty()).then_some(Reference {
            evidence: self.evidence,
            source: source.full.clone(),
            site,
            spelling: &self.written.spelling,
            role: self.role,
            targets,
        })
    }
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.start_byte() < inner.end_byte()
        && inner.end_byte() <= outer.end_byte()
}

pub(super) struct Reference<'a> {
    evidence: Evidence,
    pub(super) source: SourceRef,
    pub(super) site: SourceRef,
    pub(super) role: OccurrenceRole,
    spelling: &'a str,
    pub(super) targets: Vec<Target<'a>>,
}

pub(super) struct Target<'a> {
    pub(super) source: SourceRef,
    extent: SourceRef,
    pub(super) name: SourceRef,
    kind: EntityKind,
    spelling: &'a str,
}

impl Target<'_> {
    fn collect(&self, frame: &Frame<'_>, parents: &mut BTreeSet<FactRef>) -> Option<SymbolId> {
        let file = frame.native_file(&self.source)?;
        let definition = frame.definitions.get(&self.name.span())?.as_ref()?;
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            return None;
        };
        let target = frame.reference_declarations.get(&symbol)?.as_ref()?;
        let extent = target.evidence.source.as_ref()?;
        // The native declaration can represent an ambient const without an initializer as a Variable.
        let kind_matches = target.kind == self.kind
            || self.kind == EntityKind::Constant && target.kind == EntityKind::Variable;
        (kind_matches
            && target.canonical_name == self.spelling
            && target.language == "typescript"
            && !target.flags.contains(&EntityFlag::Synthetic)
            && target.repository == file.repository
            && target.generation == file.generation
            && (target.provenance == file.provenance
                || frame.parser_source(target.provenance, &self.source))
            && extent.content_hash() == self.source.content_hash()
            && extent.repository() == file.repository
            && extent.generation() == file.generation
            && contains(extent.span(), self.name.span())
            // The written provider can omit leading modifiers or keep trailing comments.
            && self.extent.span().start_byte() <= extent.span().start_byte()
            && extent.span().start_byte() < self.extent.span().end_byte()
            && definition.file == file.id
            && definition.role == OccurrenceRole::Definition
            && definition.source == self.name
            && (definition.provenance == file.provenance
                || frame.parser_source(definition.provenance, &self.source))
            && physical(&definition.evidence, &self.name))
        .then_some(())?;
        parents.extend([
            FactRef::Fact(file.provenance),
            FactRef::Entity(symbol),
            FactRef::Fact(definition.id),
        ]);
        Some(symbol)
    }
}

impl Reference<'_> {
    pub(super) fn append(
        &self,
        frame: &Frame<'_>,
        compiler: &ProvenanceRecord,
        response: FactId,
        removed: &mut NormalizedIrDocument,
        added: &mut NormalizedIrDocument,
    ) -> Result<(), FirstSliceError> {
        let Some(file) = frame.native_file(&self.source) else {
            return Ok(());
        };
        let Some(Some(site)) = frame.roles.get(&(self.site.span(), self.role)) else {
            return Ok(());
        };
        let correct_syntax = matches!(
            (self.evidence, self.role, site.syntax_kind.as_str()),
            (
                Evidence::ProjectType,
                OccurrenceRole::TypeUse,
                "typescript.type_identifier.reference" | "typescript.type_member_name.reference"
            ) | (
                Evidence::ProjectType,
                OccurrenceRole::Reference,
                "typescript.identifier.reference"
                    | "typescript.member_name.reference"
                    | "typescript.type_namespace_root.reference"
                    | "typescript.type_query_value.reference"
            ) | (
                Evidence::AmbientCall,
                OccurrenceRole::Reference,
                "typescript.identifier.reference"
            ) | (
                Evidence::LocalOverloadCall,
                OccurrenceRole::CallSite,
                "typescript.call.call"
            ) | (
                Evidence::AmbientReceiver | Evidence::AmbientCallRead,
                OccurrenceRole::Read,
                "typescript.value_load_identifier.reference"
            ) | (
                Evidence::AmbientReceiver,
                OccurrenceRole::Reference,
                "typescript.identifier.reference"
            )
        );
        let evidence_source = if self.role == OccurrenceRole::Read {
            // The native load may keep the full operation as its evidence.
            let Some(operation) = site.evidence.source.as_ref().filter(|source| {
                contains(source.span(), self.site.span())
                    && source.repository() == self.site.repository()
                    && source.generation() == self.site.generation()
                    && source.content_hash() == self.site.content_hash()
            }) else {
                return Ok(());
            };
            operation
        } else {
            &self.site
        };
        if !correct_syntax
            || site.source != self.site
            || site.file != file.id
            || (site.provenance != file.provenance
                && !frame.parser_source(site.provenance, &self.source))
            || site.syntactic_text_hash != content_hash(self.spelling.as_bytes())
            || !physical(&site.evidence, evidence_source)
        {
            return Ok(());
        }

        let mut parents = BTreeSet::from([
            FactRef::Fact(compiler.id),
            FactRef::Fact(response),
            FactRef::Fact(file.provenance),
            FactRef::Fact(site.provenance),
        ]);
        let mut inputs = BTreeSet::from([self.source.clone()]);
        let mut evidence = BTreeSet::from([self.site.clone(), evidence_source.clone()]);
        let mut targets = BTreeSet::new();
        for target in &self.targets {
            let Some(symbol) = target.collect(frame, &mut parents) else {
                return Ok(());
            };
            targets.insert(symbol);
            inputs.insert(target.source.clone());
            evidence.extend([target.extent.clone(), target.name.clone()]);
        }
        let binding = if targets.len() == 1 {
            OccurrenceTarget::Resolved {
                symbol: *targets.first().ok_or(FirstSliceError::Identity)?,
            }
        } else {
            OccurrenceTarget::Candidates {
                symbols: targets.iter().copied().collect(),
                total_count: u64::try_from(targets.len()).map_err(|_| FirstSliceError::Limits)?,
                completeness: rootlight_ir::CoverageStatus::Complete,
            }
        };
        let outgoing = frame.outgoing.get(&site.id).map_or(&[][..], Vec::as_slice);
        let predicate = self.evidence.predicate(self.role);
        let mut exact = BTreeSet::new();
        for edge in outgoing {
            let RelationEndpoint::Entity(symbol) = edge.object else {
                return Ok(());
            };
            if edge.provenance != site.provenance || !physical(&edge.evidence, evidence_source) {
                return Ok(());
            }
            if self.evidence == Evidence::LocalOverloadCall
                && edge.predicate == RelationPredicate::DispatchCandidate
            {
                continue;
            }
            if edge.predicate != predicate || !exact.insert(symbol) {
                return Ok(());
            }
        }
        if site.target == binding && exact == targets && exact.len() == outgoing.len() {
            return Ok(());
        }
        let mut producer = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: compiler.repository,
            generation: compiler.generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new(
                self.evidence.producer(),
                "1",
                compiler.build_context.digest(),
            )
            .map_err(|_| FirstSliceError::Identity)?,
            binary_digest: content_hash(self.evidence.rule().as_bytes()),
            frontend_version: None,
            language: "typescript".into(),
            tier: AnalysisTier::TierB,
            build_context: compiler.build_context,
            input_sources: inputs.into_iter().collect(),
            evidence_sources: evidence.into_iter().collect(),
            derivation_parents: parents.into_iter().collect(),
            rule: Some(self.evidence.rule().into()),
        };
        producer.id =
            derive_provenance_record_id(&producer).map_err(|_| FirstSliceError::Identity)?;
        let mut selected = (*site).clone();
        selected.provenance = producer.id;
        selected.target = binding;
        selected.id =
            derive_occurrence_record_id(&selected).map_err(|_| FirstSliceError::Identity)?;
        for symbol in targets {
            let mut edge = RelationRecord {
                id: FactId::from_bytes([0; 20]),
                repository: selected.repository,
                generation: selected.generation,
                subject: RelationEndpoint::Occurrence(selected.id),
                predicate,
                object: RelationEndpoint::Entity(symbol),
                confidence: selected.confidence,
                evidence_kind: EvidenceKind::Derived,
                provenance: producer.id,
                evidence: selected.evidence.clone(),
            };
            edge.id = derive_relation_record_id(&edge).map_err(|_| FirstSliceError::Identity)?;
            added.relations.push(edge);
        }
        removed.occurrences.push((*site).clone());
        removed
            .relations
            .extend(outgoing.iter().map(|edge| (**edge).clone()));
        if let Some(rows) = frame.reference_gaps.get(&self.site.span()) {
            removed.skipped_regions.extend(
                rows.iter()
                    .filter(|gap| {
                        gap.provenance == site.provenance
                            && gap.source == self.site
                            && physical(&gap.evidence, &self.site)
                    })
                    .map(|gap| (**gap).clone()),
            );
        }
        added.occurrences.push(selected);
        added.provenance.push(producer);
        Ok(())
    }
}
