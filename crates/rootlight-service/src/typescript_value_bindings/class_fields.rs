//! Joins constructor-owned field origins to physical instance reads and writes.

use super::*;
use crate::typescript_programs::callable_fields::{SourceField, append_source_field};

const RULE: &str = "typescript.class-instance-assignment-field/1";
const MEMBER: &str = "typescript.member_name.reference";
const WRITE: &str = "typescript.unproved_member_assign_write.reference";

pub(super) struct Fields<'a> {
    classes: BTreeMap<SourceSpan, Option<&'a EntityRecord>>,
    declared_members: BTreeSet<(SymbolId, &'a str)>,
    bindings: BTreeMap<SourceSpan, Binding>,
}

impl<'a> Fields<'a> {
    pub(super) fn new(
        frame: &Frame<'a>,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut classes = BTreeMap::new();
        let mut declared_members = BTreeSet::new();
        for entity in frame.entities.values().copied() {
            check_cancellation(cancellation)?;
            if entity.language != "typescript" {
                continue;
            }
            if entity.kind == EntityKind::Class
                && let Some(source) = &entity.evidence.source
            {
                classes
                    .entry(source.span())
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(entity));
            } else if matches!(entity.kind, EntityKind::Field | EntityKind::Method)
                && let Some(ContainerRef::Entity(parent)) = entity.container
            {
                declared_members.insert((parent, entity.canonical_name.as_str()));
            }
        }
        Ok(Self {
            classes,
            declared_members,
            bindings: BTreeMap::new(),
        })
    }

    pub(super) fn bind(
        &mut self,
        resolver: &mut Resolver<'a, '_>,
        changes: &mut Changes,
        site: &OccurrenceRecord,
        project_producers: &BTreeMap<FactId, FileId>,
        limits: &IrLimits,
    ) -> Result<(), FirstSliceError> {
        if site.syntax_kind != MEMBER
            || !matches!(site.target, OccurrenceTarget::Unresolved { .. })
            || project_producers.get(&site.provenance) != Some(&site.file)
        {
            return Ok(());
        }
        let span = site.source.span();
        let role = |role| resolver.frame.site(span, role);
        let load = role(OccurrenceRole::Read);
        let write = role(OccurrenceRole::Write);
        if !load
            .or(write)
            .and_then(|row| row.evidence.source.as_ref())
            .and_then(|source| resolver.frame.text(source.span()))
            .is_some_and(|text| text.starts_with("this"))
        {
            return Ok(());
        }
        resolver.syntax(site.file)?;
        let Some(Some(syntax)) = resolver.syntax.get(&site.file) else {
            return Ok(());
        };
        let Some(module) = resolver.frame.modules.get(&site.file) else {
            return Ok(());
        };
        let Some((class, definition, assignment)) = syntax
            .class_instance_assignment(
                span,
                module.snapshot.content(),
                &mut resolver.work,
                resolver.cancellation,
            )
            .map_err(|_| {
                current_cancellation(resolver.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(());
        };
        let Some(binding) = self.binding(
            &resolver.frame,
            changes,
            (class, definition, assignment),
            project_producers,
            limits,
        )?
        else {
            return Ok(());
        };
        changes.replace(&resolver.frame, site, binding, None)?;
        if let Some(load) = load.filter(|row| {
            row.syntax_kind == "typescript.value_load_member.reference"
                || (row.syntax_kind.starts_with("typescript.unproved_member_")
                    && row.syntax_kind.ends_with("_read.reference"))
        }) {
            changes.replace(&resolver.frame, load, binding, None)?;
        }
        if let Some(write) = write.filter(|row| row.syntax_kind == WRITE) {
            changes.replace(&resolver.frame, write, binding, None)?;
        }
        Ok(())
    }

    fn binding(
        &mut self,
        frame: &Frame<'a>,
        changes: &mut Changes,
        (class, definition, assignment): (SourceSpan, SourceSpan, SourceSpan),
        project_producers: &BTreeMap<FactId, FileId>,
        limits: &IrLimits,
    ) -> Result<Option<&Binding>, FirstSliceError> {
        if let std::collections::btree_map::Entry::Vacant(entry) = self.bindings.entry(definition) {
            let (Some(Some(owner)), Some(name), Some(definition_ref), Some(assignment_ref)) = (
                self.classes.get(&class),
                frame.text(definition),
                frame.physical(definition),
                frame.physical(assignment),
            ) else {
                return Ok(None);
            };
            let Some(write) = frame.site(definition, OccurrenceRole::Write) else {
                return Ok(None);
            };
            if project_producers.get(&owner.provenance) != Some(&class.file())
                || self.declared_members.contains(&(owner.id, name))
                || frame
                    .sites
                    .contains_key(&(definition, OccurrenceRole::Definition))
                || write.syntax_kind != WRITE
                || write.source != definition_ref
                || write.syntactic_text_hash != content_hash(name.as_bytes())
                || write.evidence.source.as_ref() != Some(&assignment_ref)
                || !matches!(write.target, OccurrenceTarget::Unresolved { text_hash }
                    if text_hash == write.syntactic_text_hash)
            {
                return Ok(None);
            }
            let mut proof = vec![
                owner
                    .evidence
                    .source
                    .clone()
                    .ok_or(FirstSliceError::Identity)?,
                assignment_ref.clone(),
            ];
            proof.sort_unstable();
            let mut parents = vec![FactRef::Fact(write.provenance), FactRef::Entity(owner.id)];
            parents.sort_unstable();
            let Some(symbol) = append_source_field(
                &mut changes.added,
                SourceField {
                    owner,
                    name,
                    definition: &definition_ref,
                    assignment: &assignment_ref,
                    definition_kind: "typescript.class_instance_assignment.definition",
                    rule: RULE,
                    producer: "rootlight-typescript-class-instance-fields",
                    discriminator: RULE.as_bytes().to_vec(),
                    inputs: proof.clone(),
                    parents,
                },
                limits,
            )?
            else {
                return Ok(None);
            };
            let entity = changes
                .added
                .entities
                .last()
                .ok_or(FirstSliceError::Identity)?;
            if entity.id != symbol {
                return Err(FirstSliceError::Identity);
            }
            let mut binding = Binding::new(entity, definition_ref);
            binding.sources.extend(proof);
            binding.parents.insert(FactRef::Entity(owner.id));
            entry.insert(binding);
        }
        Ok(self.bindings.get(&definition))
    }
}
