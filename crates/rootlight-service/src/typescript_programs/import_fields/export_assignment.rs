//! Select exported Namespace type aliases from a local export assignment.
//! A row must agree with the same Provider's class, Namespace and assignment in every applicable Program.
use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptProgramExportEqualsBinding, TypeScriptProgramExportEqualsNamedTypeBinding,
    TypeScriptProgramOrigin, TypeScriptProgramUmdTypeDeclaration,
};
use rootlight_ir::CoverageStatus;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Row<'a> {
    binding: &'a TypeScriptProgramExportEqualsNamedTypeBinding,
    assignment: &'a TypeScriptProgramExportEqualsBinding,
}

pub(super) fn rows<'a>(
    result: &'a TypeScriptProgramResult,
    cancel: &Cancellation,
) -> Result<Vec<Row<'a>>, FirstSliceError> {
    let mut candidates = BTreeMap::<(&str, usize), Option<(Row<'a>, usize)>>::new();
    let mut members = BTreeMap::<&str, usize>::new();
    for p in &result.programs {
        let bindings = p
            .export_equals_named_type_bindings
            .as_deref()
            .unwrap_or_default();
        if bindings.is_empty() {
            continue;
        }
        let mut owners = BTreeMap::new();
        for assignment in p.export_equals_bindings.iter().flatten() {
            check_cancellation(cancel)?;
            insert(&mut owners, assignment.source.as_str(), assignment);
        }
        for binding in bindings {
            check_cancellation(cancel)?;
            members.entry(&binding.importer).or_default();
            let Some(Some(assignment)) = owners.get(binding.provider.as_str()) else {
                continue;
            };
            let row = Row {
                binding,
                assignment,
            };
            let vote = candidates
                .entry((&binding.importer, binding.imported.start))
                .or_insert(Some((row, 0)));
            if let Some((prior, count)) = vote {
                if *prior == row {
                    *count += 1
                } else {
                    *vote = None
                }
            }
        }
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    for p in &result.programs {
        for file in &p.source_files {
            check_cancellation(cancel)?;
            if file.origin == TypeScriptProgramOrigin::Project
                && let Some(n) = members.get_mut(file.path.as_str())
            {
                *n += 1
            }
        }
    }
    Ok(candidates
        .into_iter()
        .filter_map(|((path, _), observation)| {
            let (row, count) = observation?;
            (members.get(path) == Some(&count)).then_some(row)
        })
        .collect())
}

pub(super) fn add_boundaries<'a>(
    rows: &[Row<'a>],
    points: &mut BTreeMap<&'a str, BTreeSet<usize>>,
) -> Result<(), FirstSliceError> {
    for row in rows {
        let binding = row.binding;
        let provider = binding
            .provider
            .strip_prefix(PROJECT)
            .ok_or(FirstSliceError::Identity)?;
        let path = binding
            .importer
            .strip_prefix(PROJECT)
            .ok_or(FirstSliceError::Identity)?;
        let imported = points.entry(path).or_default();
        for range in [binding.statement, binding.imported] {
            imported.extend([range.start, range.end]);
        }
        let offsets = points.entry(provider).or_default();
        for range in [
            row.assignment.statement,
            row.assignment.operand,
            binding.target.declaration,
            binding.target.name,
            row.assignment.target.declaration,
            row.assignment.target.name,
            row.assignment.namespace.declaration,
            row.assignment.namespace.name,
        ] {
            offsets.extend([range.start, range.end]);
        }
        for (declaration, prefix) in [
            (binding.target.declaration, "export "),
            (row.assignment.target.declaration, "declare "),
            (row.assignment.namespace.declaration, "declare "),
        ] {
            if let Some(start) = declaration.start.checked_add(prefix.len()) {
                offsets.insert(start);
            }
        }
    }
    Ok(())
}

pub(super) struct OwnedDecl {
    pub(super) extent: SourceRef,
    pub(super) name: SourceRef,
}
pub(super) struct Owner {
    pub(super) class: OwnedDecl,
    pub(super) namespace: OwnedDecl,
    pub(super) operand: SourceRef,
    name: String,
}

fn projected(
    source: &Source<'_>,
    row: &TypeScriptProgramUmdTypeDeclaration,
    prefix: &str,
    required: bool,
) -> Option<OwnedDecl> {
    let mut range = row.declaration;
    let text = source.text.get(range.start..range.end)?;
    if text.starts_with(prefix) {
        range.start = range.start.checked_add(prefix.len())?
    } else if required {
        return None;
    }
    Some(OwnedDecl {
        extent: source.reference(range)?,
        name: source.reference(row.name)?,
    })
}

pub(super) fn site(row: Row<'_>, sources: &BTreeMap<&str, Source<'_>>) -> Option<Site> {
    let binding = row.binding;
    let source = sources.get(binding.importer.strip_prefix(PROJECT)?)?;
    let provider = sources.get(binding.provider.strip_prefix(PROJECT)?)?;
    let assignment = row.assignment;
    let target = projected(provider, &binding.target, "export ", true)?;
    let namespace = projected(provider, &assignment.namespace, "declare ", false)?;
    let class = projected(provider, &assignment.target, "declare ", false)?;
    let operand = provider.reference(assignment.operand)?;
    Some(Site {
        consumer: source.full.clone(),
        leaf: provider.full.clone(),
        barrel: provider.full.clone(),
        field: source.reference(binding.imported)?,
        import: source.reference(binding.statement)?,
        export: provider.reference(assignment.statement)?,
        public_field: operand.clone(),
        remote_field: target.name.clone(),
        declaration: target.extent,
        definition: target.name,
        public: binding.name.clone(),
        remote: binding.name.clone(),
        proof: RouteEvidence::Assignment(Box::new(Owner {
            class,
            namespace,
            operand,
            name: assignment.name.clone(),
        })),
    })
}

impl Owner {
    pub(super) fn authenticate(
        &self,
        frame: &Frame<'_>,
        file: &FileRecord,
        module: &EntityRecord,
    ) -> Option<(SymbolId, Vec<FactRef>)> {
        let declared = |shape: &OwnedDecl,
                        kind,
                        syntax: &str|
         -> Option<(&EntityRecord, &OccurrenceRecord, &RelationRecord)> {
            let target = frame
                .declarations
                .get(&(shape.extent.span(), kind, self.name.clone()))
                .copied()
                .flatten()?;
            let definition = frame
                .definitions
                .get(&shape.name.span())
                .copied()
                .flatten()?;
            let edge = frame.edges.get(&target.id).copied().flatten()?;
            if target.kind != kind
                || target.repository != file.repository
                || target.generation != file.generation
                || target.language != "typescript"
                || target.tier != AnalysisTier::TierB
                || target.provenance != file.provenance
                || target.canonical_name != self.name
                || target.display_name != self.name
                || target.container != Some(ContainerRef::Entity(module.id))
                || target.flags.iter().any(|f| {
                    matches!(
                        f,
                        EntityFlag::External | EntityFlag::Generated | EntityFlag::Synthetic
                    )
                })
                || !physical(&target.evidence, &shape.extent)
                || definition.repository != file.repository
                || definition.generation != file.generation
                || definition.file != file.id
                || definition.provenance != file.provenance
                || definition.enclosing != Some(target.id)
                || definition.target != (OccurrenceTarget::Resolved { symbol: target.id })
                || definition.syntactic_text_hash != content_hash(self.name.as_bytes())
                || definition.syntax_kind != syntax
                || definition.source != shape.name
                || !physical(&definition.evidence, &shape.name)
                || derive_occurrence_record_id(definition).ok() != Some(definition.id)
                || edge.repository != file.repository
                || edge.generation != file.generation
                || edge.object != RelationEndpoint::Occurrence(definition.id)
                || edge.provenance != file.provenance
                || edge.evidence_kind != EvidenceKind::Syntax
                || !physical(&edge.evidence, &shape.extent)
                || derive_relation_record_id(edge).ok() != Some(edge.id)
            {
                return None;
            }
            Some((target, definition, edge))
        };
        let (class, class_name, class_at) = declared(
            &self.class,
            EntityKind::Class,
            "typescript.type_identifier.definition",
        )?;
        let (namespace, namespace_name, namespace_at) = declared(
            &self.namespace,
            EntityKind::Namespace,
            "typescript.identifier.definition",
        )?;
        let operand = frame
            .roles
            .get(&(self.operand.span(), OccurrenceRole::Reference))
            .copied()
            .flatten()?;
        if operand.file != file.id
            || operand.repository != file.repository
            || operand.generation != file.generation
            || operand.provenance != file.provenance
            || operand.source != self.operand
            || !physical(&operand.evidence, &self.operand)
            || operand.syntactic_text_hash != content_hash(self.name.as_bytes())
            || operand.syntax_kind != "typescript.export_assignment_operand.reference"
            || derive_occurrence_record_id(operand).ok() != Some(operand.id)
        {
            return None;
        }
        let values = BTreeSet::from([class.id, namespace.id]);
        match &operand.target {
            OccurrenceTarget::Candidates {
                symbols,
                total_count: 2,
                completeness: CoverageStatus::Complete,
            } if symbols.len() == 2
                && symbols.iter().copied().collect::<BTreeSet<_>>() == values => {}
            OccurrenceTarget::Resolved { symbol } if *symbol == class.id => {}
            _ => return None,
        }
        // The operand may be replaced later when its value resolves. Store its source and stable owned definitions.
        Some((
            namespace.id,
            vec![
                FactRef::Entity(class.id),
                FactRef::Entity(namespace.id),
                FactRef::Fact(class_name.id),
                FactRef::Fact(namespace_name.id),
                FactRef::Fact(class_at.id),
                FactRef::Fact(namespace_at.id),
            ],
        ))
    }
}
