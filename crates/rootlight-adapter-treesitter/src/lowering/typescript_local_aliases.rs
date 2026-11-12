//! Preserve source-certified local type availability without exact promotion.
//! Native scope ancestry selects one written alias; other type binders stop
//! outward lookup, while file-level aliases retain generic resolution.

use std::{collections::HashMap, mem::size_of};

use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, SymbolId, content_hash};
use rootlight_ir::{EntityKind, OccurrenceRecord, OccurrenceRole, SourceSpan};

use super::MaterializedEntity;

pub(super) const DEFINITION: &str = "typescript.local_type_alias.type_identifier.definition";
pub(super) const TYPE_USE: &str = "typescript.local_type_alias.type_use.reference";
pub(super) const BLOCKED: &str = "typescript.local_type_alias.unavailable_type_use.reference";

#[derive(Clone, Copy)]
enum Target {
    Local(SymbolId),
    GlobalAlias,
    Other,
    Blocked,
}

#[derive(Clone, Copy)]
struct Binding {
    scope: u64,
    name: ContentHash,
    declaration: u64,
    target: Target,
}

impl Binding {
    fn key(self) -> (u64, ContentHash, u64) {
        (self.scope, self.name, self.declaration)
    }
}

pub(super) enum Lookup {
    Candidate(SymbolId),
    Blocked,
    NotLocal,
}

#[derive(Default)]
pub(super) struct Targets {
    bindings: Vec<Binding>,
    names: Vec<ContentHash>,
    base_bytes: usize,
    memory_limit: usize,
    pub(super) modeled_peak: usize,
}

impl Targets {
    #[expect(
        clippy::too_many_arguments,
        reason = "native facts, materialized targets and admission identities remain explicit"
    )]
    pub(super) fn new<'source>(
        facts: &[SyntaxFact],
        by_id: &HashMap<u64, &SyntaxFact>,
        entities: &HashMap<u64, MaterializedEntity>,
        text_for: impl Fn(SourceSpan) -> Result<&'source str, AdapterError>,
        maximum_name_bytes: usize,
        base_bytes: impl FnOnce() -> Result<usize, AdapterError>,
        memory_limit: usize,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut local = 0_usize;
        let mut definitions = 0_usize;
        for fact in facts {
            cancellation.check()?;
            if definition(fact) {
                definitions = super::checked_add(definitions, 1)?;
                if fact.syntax_kind().as_str() == DEFINITION {
                    local = super::checked_add(local, 1)?;
                }
            }
        }
        if local == 0 {
            return Ok(Self::default());
        }
        let mut targets = Self {
            base_bytes: base_bytes()?,
            memory_limit,
            ..Self::default()
        };
        targets.peak(bytes::<Binding>(definitions)?)?;
        targets
            .bindings
            .try_reserve_exact(definitions)
            .map_err(|_| SinkError::AllocationFailed)?;
        targets.peak(bytes::<ContentHash>(local)?)?;
        targets
            .names
            .try_reserve_exact(local)
            .map_err(|_| SinkError::AllocationFailed)?;
        targets.peak(0)?;
        for fact in facts {
            cancellation.check()?;
            if !definition(fact) {
                continue;
            }
            let Some(declaration) = declaration(fact, by_id, cancellation)? else {
                continue;
            };
            let Some(kind) = super::structural_entity_kind(declaration) else {
                continue;
            };
            if !matches!(
                kind,
                EntityKind::TypeAlias
                    | EntityKind::TypeParameter
                    | EntityKind::Class
                    | EntityKind::Interface
                    | EntityKind::Enum
                    | EntityKind::Import
                    | EntityKind::Namespace
            ) {
                continue;
            }
            let text = text_for(fact.span())?;
            if text.len() <= maximum_name_bytes && text.contains('\\') {
                targets.peak(super::checked_add(text.len().max(8), size_of::<String>())?)?;
            }
            let Some(name) =
                rootlight_adapter_sdk::canonical_ecmascript_identifier(text, maximum_name_bytes)
            else {
                continue;
            };
            let name = content_hash(name.as_bytes());
            let marked = fact.syntax_kind().as_str() == DEFINITION && kind == EntityKind::TypeAlias;
            if marked {
                targets.names.push(name);
            }
            let Some(scope) = binding_scope(declaration, by_id, cancellation)? else {
                continue;
            };
            let target = if marked {
                entities
                    .get(&declaration.local_id())
                    .filter(|entity| {
                        entity.record.language == "typescript"
                            && entity.record.kind == EntityKind::TypeAlias
                    })
                    .map_or(Target::Blocked, |entity| Target::Local(entity.record.id))
            } else if kind == EntityKind::TypeAlias {
                Target::GlobalAlias
            } else if matches!(kind, EntityKind::TypeParameter | EntityKind::Import) {
                Target::Blocked
            } else {
                Target::Other
            };
            targets.bindings.push(Binding {
                scope,
                name,
                declaration: declaration.local_id(),
                target,
            });
        }
        targets.peak(bytes::<Binding>(crate::runtime::sort_scratch_capacity(
            targets.bindings.len(),
        ))?)?;
        crate::runtime::sort_cancellable_by(&mut targets.bindings, cancellation, |left, right| {
            left.key().cmp(&right.key())
        })?;
        targets.bindings.dedup_by_key(|binding| binding.key());
        targets.peak(bytes::<ContentHash>(
            crate::runtime::sort_scratch_capacity(targets.names.len()),
        )?)?;
        crate::runtime::sort_cancellable_by(&mut targets.names, cancellation, Ord::cmp)?;
        targets.names.dedup();
        targets.peak(0)?;
        Ok(targets)
    }

    pub(super) fn retained_bytes(&self) -> Result<usize, AdapterError> {
        if self.memory_limit == 0 {
            return Ok(0);
        }
        super::checked_add(
            size_of::<Self>(),
            super::checked_add(
                bytes::<Binding>(self.bindings.capacity())?,
                bytes::<ContentHash>(self.names.capacity())?,
            )?,
        )
    }

    fn peak(&mut self, temporary: usize) -> Result<(), AdapterError> {
        let retained = self.retained_bytes()?;
        let observed =
            super::checked_add(self.base_bytes, super::checked_add(retained, temporary)?)?;
        super::require_resource_limit(
            rootlight_adapter_sdk::ResourceKind::ReportedMemoryBytes,
            observed,
            self.memory_limit,
        )?;
        self.modeled_peak = self.modeled_peak.max(observed);
        Ok(())
    }

    pub(super) fn lookup(
        &self,
        fact: &SyntaxFact,
        occurrence: &OccurrenceRecord,
        by_id: &HashMap<u64, &SyntaxFact>,
        cancellation: &Cancellation,
    ) -> Result<Lookup, AdapterError> {
        cancellation.check()?;
        if occurrence.role != OccurrenceRole::TypeUse
            || fact.syntax_kind().as_str() != "typescript.type_identifier.reference"
            || self
                .names
                .binary_search(&occurrence.syntactic_text_hash)
                .is_err()
        {
            return Ok(Lookup::NotLocal);
        }
        let mut parent = fact.parent();
        for _ in 0..by_id.len() {
            cancellation.check()?;
            let Some(id) = parent else {
                return Ok(Lookup::NotLocal);
            };
            let Some(ancestor) = by_id.get(&id).copied() else {
                return Ok(Lookup::Blocked);
            };
            if matches!(
                ancestor.kind(),
                SyntaxFactKind::Scope | SyntaxFactKind::Module | SyntaxFactKind::Root
            ) {
                let key = (id, occurrence.syntactic_text_hash);
                let first = self
                    .bindings
                    .partition_point(|binding| (binding.scope, binding.name) < key);
                let last = self
                    .bindings
                    .partition_point(|binding| (binding.scope, binding.name) <= key);
                match &self.bindings[first..last] {
                    [] => {}
                    [binding] => {
                        return Ok(match binding.target {
                            Target::Local(symbol) => Lookup::Candidate(symbol),
                            Target::Blocked => Lookup::Blocked,
                            Target::GlobalAlias | Target::Other => Lookup::NotLocal,
                        });
                    }
                    _ => return Ok(Lookup::Blocked),
                }
            }
            parent = ancestor.parent();
        }
        Ok(Lookup::Blocked)
    }
}

fn bytes<T>(count: usize) -> Result<usize, AdapterError> {
    count
        .checked_mul(size_of::<T>())
        .ok_or_else(|| SinkError::AccountingOverflow.into())
}

fn definition(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && fact.syntax_kind().as_str().starts_with("typescript.")
        && fact.syntax_kind().as_str().ends_with(".definition")
}

fn declaration<'a>(
    fact: &SyntaxFact,
    by_id: &HashMap<u64, &'a SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<Option<&'a SyntaxFact>, AdapterError> {
    let mut parent = fact.parent();
    for _ in 0..by_id.len() {
        cancellation.check()?;
        let Some(ancestor) = parent.and_then(|id| by_id.get(&id).copied()) else {
            return Ok(None);
        };
        if ancestor.kind() == SyntaxFactKind::Declaration {
            return Ok(Some(ancestor));
        }
        parent = ancestor.parent();
    }
    Ok(None)
}

fn binding_scope(
    declaration: &SyntaxFact,
    by_id: &HashMap<u64, &SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<Option<u64>, AdapterError> {
    let mut parent = declaration.parent();
    let mut root = None;
    for _ in 0..by_id.len() {
        cancellation.check()?;
        let Some(id) = parent else { return Ok(root) };
        let Some(ancestor) = by_id.get(&id).copied() else {
            return Ok(None);
        };
        if ancestor.kind() == SyntaxFactKind::Scope
            && (ancestor.span() != declaration.span()
                || ancestor.syntax_kind().as_str().ends_with(".lambda.scope")
                || ancestor.syntax_kind().as_str() == "typescript.class_expression.scope")
        {
            return Ok(Some(id));
        }
        root = Some(id);
        parent = ancestor.parent();
    }
    Ok(None)
}
