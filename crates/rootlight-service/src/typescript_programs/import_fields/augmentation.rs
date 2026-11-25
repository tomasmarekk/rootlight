//! Require each nonphysical Interface to belong to the actual Namespace of the external module augmentation.
use super::*;
use rootlight_adapters::typescript_program::TypeScriptProgramAugmentedReexport as Row;

pub(super) struct Contribution {
    pub(super) file: SourceRef,
    pub(super) declaration: SourceRef,
    pub(super) name: SourceRef,
    pub(super) owner: SourceRef,
    pub(super) literal: SourceRef,
    module: String,
}

pub(super) fn rows<'a>(
    result: &'a TypeScriptProgramResult,
    cancel: &Cancellation,
) -> Result<Vec<&'a Row>, FirstSliceError> {
    let mut seen = BTreeMap::new();
    for program in &result.programs {
        for row in program
            .explicit_augmented_interface_reexports
            .iter()
            .flatten()
        {
            check_cancellation(cancel)?;
            seen.entry((&row.source, row.import.name.start))
                .or_insert(row);
        }
    }
    Ok(seen.into_values().collect())
}

pub(super) fn add_boundaries<'a>(
    rows: &[&'a Row],
    points: &mut BTreeMap<&'a str, BTreeSet<usize>>,
) -> Result<(), FirstSliceError> {
    for row in rows {
        let mut add =
            |path: &'a str, ranges: &[TypeScriptProgramRange]| -> Result<(), FirstSliceError> {
                let selected = points
                    .entry(
                        path.strip_prefix(PROJECT)
                            .ok_or(FirstSliceError::Identity)?,
                    )
                    .or_default();
                for r in ranges {
                    selected.extend([r.start, r.end]);
                }
                Ok(())
            };
        add(&row.source, &[row.import.statement, row.import.name])?;
        add(
            &row.barrel.path,
            &[
                row.barrel.statement,
                row.barrel.module_literal,
                row.barrel.public,
                row.barrel.remote,
            ],
        )?;
        for decl in &row.declarations {
            if let Some(owner) = &decl.augmentation {
                add(
                    &decl.path,
                    &[decl.declaration, decl.name, owner.statement, owner.literal],
                )?;
            } else {
                let mut extent = decl.declaration;
                extent.start = extent
                    .start
                    .checked_add("export ".len())
                    .ok_or(FirstSliceError::Identity)?;
                add(&decl.path, &[extent, decl.name])?;
            }
        }
    }
    Ok(())
}

pub(super) fn site(
    row: &Row,
    input: &BTreeMap<&str, Source<'_>>,
    census: &BTreeMap<FileId, Option<TypeScriptExplicitNameRoutes<'_>>>,
) -> Option<Site> {
    let source = |p: &str| p.strip_prefix(PROJECT).and_then(|path| input.get(path));
    let client = source(&row.source)?;
    let barrel = source(&row.barrel.path)?;
    let leaf = source(&row.physical_module)?;
    let name = client
        .text
        .get(row.import.name.start..row.import.name.end)?;
    let names = census.get(&barrel.snapshot.file())?.as_ref()?;
    let TypeScriptExplicitNameSelection::Route(written) = names.select(name) else {
        return None;
    };
    let export = barrel.reference(row.barrel.statement)?;
    let public_field = barrel.reference(row.barrel.public)?;
    let remote_field = barrel.reference(row.barrel.remote)?;
    if written.remote != name
        || written.statement != export.span()
        || written.public_span != public_field.span()
        || written.remote_span != remote_field.span()
    {
        return None;
    }
    let mut physical = None;
    let mut extra = Vec::new();
    for decl in &row.declarations {
        let file = source(&decl.path)?;
        if let Some(owner) = &decl.augmentation {
            let literal = file.text.get(owner.literal.start..owner.literal.end)?;
            extra.push(Contribution {
                file: file.full.clone(),
                declaration: file.reference(decl.declaration)?,
                name: file.reference(decl.name)?,
                owner: file.reference(owner.statement)?,
                literal: file.reference(owner.literal)?,
                module: literal.get(1..literal.len().checked_sub(1)?)?.to_owned(),
            });
        } else {
            if physical.is_some() || decl.path != row.physical_module {
                return None;
            }
            let mut extent = decl.declaration;
            extent.start = extent.start.checked_add("export ".len())?;
            physical = Some((file.reference(extent)?, file.reference(decl.name)?));
        }
    }
    let (declaration, definition) = physical?;
    if extra.is_empty() {
        return None;
    }
    Some(Site {
        proof: RouteEvidence::Augmented(extra),
        consumer: client.full.clone(),
        barrel: barrel.full.clone(),
        leaf: leaf.full.clone(),
        field: client.reference(row.import.name)?,
        import: client.reference(row.import.statement)?,
        export,
        public_field,
        remote_field,
        declaration,
        definition,
        public: name.to_owned(),
        remote: name.to_owned(),
    })
}

impl Contribution {
    pub(super) fn authenticate(
        &self,
        frame: &Frame<'_>,
        name: &str,
    ) -> Option<(SymbolId, Vec<FactRef>)> {
        let file = frame.native_file(&self.file)?;
        let module = frame.modules.get(&file.id).copied().flatten()?;
        if module.repository != file.repository
            || module.generation != file.generation
            || module.provenance != file.provenance
            || module.canonical_name != file.path
            || module.flags != [EntityFlag::Synthetic]
            || !physical(&module.evidence, &self.file)
        {
            return None;
        }
        let validate = |kind: EntityKind,
                        spelling: &str,
                        extent: &SourceRef,
                        at: &SourceRef,
                        syntax: &str,
                        parent: SymbolId|
         -> Option<(SymbolId, [FactRef; 3])> {
            let e = frame
                .declarations
                .get(&(extent.span(), kind, spelling.to_owned()))
                .copied()
                .flatten()?;
            let d = frame.definitions.get(&at.span()).copied().flatten()?;
            let edge = frame.edges.get(&e.id).copied().flatten()?;
            if e.repository != file.repository
                || e.generation != file.generation
                || e.provenance != file.provenance
                || e.tier != AnalysisTier::TierB
                || e.language != "typescript"
                || e.flags.iter().any(|f| {
                    matches!(
                        f,
                        EntityFlag::External | EntityFlag::Synthetic | EntityFlag::Generated
                    )
                })
                || !physical(&e.evidence, extent)
                || e.container != Some(ContainerRef::Entity(parent))
                || e.display_name != spelling
                || d.repository != file.repository
                || d.generation != file.generation
                || d.file != file.id
                || d.provenance != file.provenance
                || d.source != *at
                || d.enclosing != Some(e.id)
                || d.target != (OccurrenceTarget::Resolved { symbol: e.id })
                || !physical(&d.evidence, at)
                || d.syntax_kind != syntax
                || derive_occurrence_record_id(d).ok() != Some(d.id)
                || edge.repository != file.repository
                || edge.generation != file.generation
                || edge.provenance != file.provenance
                || edge.evidence_kind != EvidenceKind::Syntax
                || !physical(&edge.evidence, extent)
                || edge.object != RelationEndpoint::Occurrence(d.id)
                || derive_relation_record_id(edge).ok() != Some(edge.id)
            {
                return None;
            }
            Some((
                e.id,
                [
                    FactRef::Entity(e.id),
                    FactRef::Fact(d.id),
                    FactRef::Fact(edge.id),
                ],
            ))
        };
        let (owner, owner_facts) = validate(
            EntityKind::Namespace,
            &self.module,
            &self.owner,
            &self.literal,
            "typescript.module_augmentation_name.definition",
            module.id,
        )?;
        let (declared, decl_facts) = validate(
            EntityKind::Interface,
            name,
            &self.declaration,
            &self.name,
            "typescript.type_identifier.definition",
            owner,
        )?;
        let mut facts = vec![FactRef::Fact(file.provenance), FactRef::Entity(module.id)];
        facts.extend(owner_facts);
        facts.extend(decl_facts);
        Some((declared, facts))
    }
}

pub(super) fn owned_edge(role: &OccurrenceRecord, edge: &RelationRecord, base: SymbolId) -> bool {
    edge.subject == RelationEndpoint::Occurrence(role.id)
        && edge.object == RelationEndpoint::Entity(base)
        && edge.predicate == RelationPredicate::RefersTo
        && edge.repository == role.repository
        && edge.generation == role.generation
        && edge.provenance == role.provenance
        && edge.confidence == role.confidence
        && edge.evidence_kind == EvidenceKind::Derived
        && physical(&edge.evidence, &role.source)
        && derive_relation_record_id(edge).ok() == Some(edge.id)
}
