//! Join native Jsonnet reference certificates to current written declarations.
//! Exact source/owner/Definition witnesses are required; absent, duplicate or
//! foreign materialization never falls back to a Python or imported target.

use std::collections::HashMap;

use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::{SymbolId, content_hash};
use rootlight_ir::{
    ContainerRef, EntityKind, OccurrenceRecord, OccurrenceRole, OccurrenceTarget, SourceRef,
    SourceSpan,
};

use super::{MaterializedEntity, jsonnet};

fn same_source(left: &SourceRef, right: &SourceRef) -> bool {
    *left == super::source_for_span(right, left.span())
}

struct ReferenceOwner<'a> {
    fact: &'a SyntaxFact,
    physical: SourceSpan,
    lexical: &'a MaterializedEntity,
    enclosing: &'a MaterializedEntity,
}

pub(super) struct Targets<'a> {
    source: &'a SourceRef,
    module: Option<&'a MaterializedEntity>,
    names: HashMap<(ContainerRef, &'a str), Option<&'a MaterializedEntity>>,
    owners: HashMap<u64, ReferenceOwner<'a>>,
}

impl<'a> Targets<'a> {
    /// Joins only complete current native contexts and exact declaration/name pairs.
    pub(super) fn new<'text>(
        facts: &'a [SyntaxFact],
        entities: &'a HashMap<u64, MaterializedEntity>,
        source: &'a SourceRef,
        mut text: impl FnMut(SourceSpan) -> Result<&'text str, AdapterError>,
        mut physical: impl FnMut(SourceSpan) -> Result<SourceSpan, AdapterError>,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut by_id = HashMap::new();
        let mut contexts = HashMap::<SourceSpan, Option<&SyntaxFact>>::new();
        let mut file_context = None;
        let mut witnesses = HashMap::<(SourceSpan, &'static str), usize>::new();
        let mut roots = 0usize;
        let mut file_contexts = 0usize;
        let mut module = None;
        let mut modules = 0usize;
        by_id
            .try_reserve(facts.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        contexts
            .try_reserve(facts.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        witnesses
            .try_reserve(facts.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for fact in facts {
            cancel.check()?;
            by_id
                .entry(fact.local_id())
                .and_modify(|item| *item = None)
                .or_insert(Some(fact));
            let span = physical(fact.span())?;
            let label = fact.syntax_kind().as_str();
            if fact.kind() == SyntaxFactKind::Root
                && label == "jsonnet.file.root"
                && fact.parent().is_none()
                && span == source.span()
                && span.start_byte() == 0
            {
                roots = roots.saturating_add(1);
            }
            if fact.kind() == SyntaxFactKind::Signature
                && label == "jsonnet.binding_context.signature"
                && span == source.span()
            {
                file_contexts = file_contexts.saturating_add(1);
                file_context = Some(fact);
            }
            if fact.kind() == SyntaxFactKind::Signature
                && label == "jsonnet.lexical_context.signature"
            {
                contexts
                    .entry(span)
                    .and_modify(|context| *context = None)
                    .or_insert(Some(fact));
            }
            let witness = match (fact.kind(), label) {
                (SyntaxFactKind::Declaration, "jsonnet.function.declaration") => Some("function"),
                (SyntaxFactKind::Declaration, "jsonnet.parameter.declaration") => Some("parameter"),
                (SyntaxFactKind::Declaration, "jsonnet.variable.declaration") => Some("variable"),
                (SyntaxFactKind::Occurrence, "jsonnet.name.definition") => Some("definition"),
                _ => None,
            };
            if let Some(witness) = witness {
                witnesses
                    .entry((span, witness))
                    .and_modify(|count| *count = 2)
                    .or_insert(1);
            }
        }
        for entity in entities.values() {
            cancel.check()?;
            if entity.record.language == "jsonnet"
                && entity.record.kind == EntityKind::Module
                && entity
                    .record
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|item| same_source(item, source) && item.span() == source.span())
            {
                modules = modules.saturating_add(1);
                module = Some(entity);
            }
        }
        if roots != 1 || modules != 1 || file_contexts != 1 {
            return Ok(Self {
                source,
                module: None,
                names: HashMap::new(),
                owners: HashMap::new(),
            });
        }
        let mut names = HashMap::new();
        names
            .try_reserve(entities.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for (local, entity) in entities {
            cancel.check()?;
            if entity.record.language != "jsonnet"
                || !matches!(
                    entity.record.kind,
                    EntityKind::Function | EntityKind::Parameter | EntityKind::Variable
                )
            {
                continue;
            }
            let key = (entity.direct_parent, entity.record.canonical_name.as_str());
            if names.insert(key, None).is_some() {
                continue;
            }
            let Some(declaration) = by_id.get(local).copied().flatten() else {
                continue;
            };
            let Some(definition) = entity
                .definition_local_id
                .and_then(|id| by_id.get(&id))
                .copied()
                .flatten()
            else {
                continue;
            };
            let expected = match entity.record.kind {
                EntityKind::Function => ("jsonnet.function.declaration", "function"),
                EntityKind::Parameter => ("jsonnet.parameter.declaration", "parameter"),
                EntityKind::Variable => ("jsonnet.variable.declaration", "variable"),
                _ => continue,
            };
            let declaration_span = physical(declaration.span())?;
            let definition_span = physical(definition.span())?;
            let Some(evidence) = entity.record.evidence.source.as_ref() else {
                continue;
            };
            if declaration.kind() != SyntaxFactKind::Declaration
                || declaration.syntax_kind().as_str() != expected.0
                || definition.kind() != SyntaxFactKind::Occurrence
                || definition.syntax_kind().as_str() != "jsonnet.name.definition"
                || definition.parent() != Some(*local)
                || witnesses.get(&(declaration_span, expected.1)) != Some(&1)
                || witnesses.get(&(definition_span, "definition")) != Some(&1)
                || entity.record.repository != source.repository()
                || entity.record.generation != source.generation()
                || entity.record.container != Some(entity.direct_parent)
                || !same_source(evidence, source)
                || evidence.span() != declaration_span
                || !super::span_contains(declaration_span, definition_span)
                || text(definition.span())? != entity.record.canonical_name
            {
                continue;
            }
            names.insert(key, Some(entity));
        }
        let mut owners = HashMap::new();
        owners
            .try_reserve(facts.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        if let Some(module) = module {
            for fact in facts.iter().filter(|fact| jsonnet::required(fact)) {
                cancel.check()?;
                if by_id.get(&fact.local_id()).copied().flatten() != Some(fact) {
                    continue;
                }
                let physical_span = physical(fact.span())?;
                let mut parent = fact.parent();
                let mut child_span = physical_span;
                let mut nearest: Option<&MaterializedEntity> = None;
                let mut previous: Option<&MaterializedEntity> = None;
                let mut lexical = None;
                // The finite unique-ID parent chain must reach this exact file
                // module. Missing, cyclic and foreign ancestry cannot authorize a use.
                for _ in 0..facts.len() {
                    cancel.check()?;
                    let Some(local) = parent else {
                        break;
                    };
                    let Some(parent_fact) = by_id.get(&local).copied().flatten() else {
                        break;
                    };
                    let parent_span = physical(parent_fact.span())?;
                    if !super::span_contains(parent_span, child_span) {
                        break;
                    }
                    // Every transparent link is a specific written Jsonnet
                    // owner. Unmaterialized or foreign facts cannot bridge a
                    // missing local owner to the module fallback.
                    let expected = match (parent_fact.kind(), parent_fact.syntax_kind().as_str()) {
                        (SyntaxFactKind::Module, "jsonnet.file.module") => Some(EntityKind::Module),
                        (SyntaxFactKind::Declaration, "jsonnet.function.declaration") => {
                            Some(EntityKind::Function)
                        }
                        (SyntaxFactKind::Declaration, "jsonnet.variable.declaration") => {
                            Some(EntityKind::Variable)
                        }
                        (SyntaxFactKind::Scope, "jsonnet.function.scope") => {
                            if !previous.is_some_and(|entity| {
                                entity.record.kind == EntityKind::Function
                                    && entity
                                        .record
                                        .evidence
                                        .source
                                        .as_ref()
                                        .is_some_and(|evidence| evidence.span() == parent_span)
                            }) {
                                break;
                            }
                            None
                        }
                        _ => break,
                    };
                    if expected.is_some_and(|kind| {
                        entities
                            .get(&local)
                            .is_none_or(|entity| entity.record.kind != kind)
                    }) {
                        break;
                    }
                    if let Some(entity) = entities.get(&local) {
                        let Some(evidence) = entity.record.evidence.source.as_ref() else {
                            break;
                        };
                        if entity.record.language != "jsonnet"
                            || entity.record.repository != source.repository()
                            || entity.record.generation != source.generation()
                            || entity.record.provenance != module.record.provenance
                            || entity.record.container != Some(entity.direct_parent)
                            || !same_source(evidence, source)
                            || evidence.span() != parent_span
                            || previous.is_some_and(|child| {
                                child.direct_parent != ContainerRef::Entity(entity.record.id)
                            })
                        {
                            break;
                        }
                        nearest.get_or_insert(entity);
                        if entity.record.kind == EntityKind::Function {
                            if lexical.is_some()
                                || !contexts
                                    .get(&parent_span)
                                    .copied()
                                    .flatten()
                                    .is_some_and(|context| context.parent() == Some(local))
                                || !names
                                    .get(&(
                                        entity.direct_parent,
                                        entity.record.canonical_name.as_str(),
                                    ))
                                    .copied()
                                    .flatten()
                                    .is_some_and(|written| written.record == entity.record)
                            {
                                break;
                            }
                            lexical = Some(entity);
                        }
                        if entity.record.kind == EntityKind::Module {
                            let root = parent_fact
                                .parent()
                                .and_then(|id| by_id.get(&id).copied().flatten());
                            if entity.record != module.record
                                || parent_fact.kind() != SyntaxFactKind::Module
                                || parent_fact.syntax_kind().as_str() != "jsonnet.file.module"
                                || parent_span != source.span()
                                || !file_context
                                    .is_some_and(|context| context.parent() == Some(local))
                                || !root.is_some_and(|root| {
                                    root.kind() == SyntaxFactKind::Root
                                        && root.syntax_kind().as_str() == "jsonnet.file.root"
                                        && root.parent().is_none()
                                        && root.span() == parent_fact.span()
                                })
                            {
                                break;
                            }
                            if let Some(enclosing) = nearest {
                                owners.insert(
                                    fact.local_id(),
                                    ReferenceOwner {
                                        fact,
                                        physical: physical_span,
                                        lexical: lexical.unwrap_or(module),
                                        enclosing,
                                    },
                                );
                            }
                            break;
                        }
                        previous = Some(entity);
                    }
                    child_span = parent_span;
                    parent = parent_fact.parent();
                }
            }
        }
        Ok(Self {
            source,
            module,
            names,
            owners,
        })
    }

    /// Resolves exactly one certified lexical use; no call or execution fact is emitted.
    pub(super) fn resolve(
        &self,
        fact: &SyntaxFact,
        physical: SourceSpan,
        occurrence: &OccurrenceRecord,
        enclosing: Option<&MaterializedEntity>,
        text: &str,
        cancel: &Cancellation,
    ) -> Result<Option<SymbolId>, AdapterError> {
        cancel.check()?;
        let Some(module) = self.module else {
            return Ok(None);
        };
        if !jsonnet::required(fact)
            || occurrence.syntax_kind != fact.syntax_kind().as_str()
            || !matches!(
                occurrence.syntax_kind.as_str(),
                "jsonnet.module.reference" | "jsonnet.local.reference"
            )
            || occurrence.role != OccurrenceRole::Reference
            || !matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
            || occurrence.repository != self.source.repository()
            || occurrence.generation != self.source.generation()
            || occurrence.file != self.source.span().file()
            || occurrence.source.span() != physical
            || !same_source(&occurrence.source, self.source)
            || occurrence.syntactic_text_hash != content_hash(text.as_bytes())
        {
            return Ok(None);
        }
        let Some(proof) = self.owners.get(&fact.local_id()) else {
            return Ok(None);
        };
        if proof.fact != fact
            || proof.physical != physical
            || occurrence.enclosing != Some(proof.enclosing.record.id)
            || !enclosing.is_some_and(|entity| entity.record == proof.enclosing.record)
            || occurrence.provenance != proof.lexical.record.provenance
            || occurrence.provenance != proof.enclosing.record.provenance
        {
            return Ok(None);
        }
        let owner = ContainerRef::Entity(proof.lexical.record.id);
        let target_owner = match occurrence.syntax_kind.as_str() {
            "jsonnet.module.reference" => ContainerRef::Entity(module.record.id),
            "jsonnet.local.reference" if owner != ContainerRef::Entity(module.record.id) => owner,
            _ => return Ok(None),
        };
        let selected = self.names.get(&(target_owner, text));
        let Some(target) = selected.copied().flatten() else {
            return Ok(None);
        };
        let Some(evidence) = target.record.evidence.source.as_ref() else {
            return Ok(None);
        };
        if target.record.provenance != occurrence.provenance
            || evidence.span().end_byte() > physical.start_byte()
        {
            return Ok(None);
        }
        Ok(Some(target.record.id))
    }
}

#[cfg(test)]
#[path = "jsonnet_targets_tests.rs"]
mod tests;
