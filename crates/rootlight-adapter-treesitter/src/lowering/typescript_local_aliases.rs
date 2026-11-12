//! Preserve source-certified local type availability without exact promotion.
//! Native scope ancestry selects written local aliases or ordinary parameters;
//! other type binders stop outward lookup, while outer names retain generic resolution.

use std::{collections::HashMap, mem::size_of};

use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, SymbolId, content_hash};
use rootlight_ir::{EntityKind, OccurrenceRecord, OccurrenceRole, SourceSpan};

use super::MaterializedEntity;

pub(super) const DEFINITION: &str = "typescript.local_type_alias.type_identifier.definition";
pub(super) const TYPE_USE: &str = "typescript.local_type_alias.type_use.reference";
pub(super) const BLOCKED: &str = "typescript.local_type_alias.unavailable_type_use.reference";
pub(super) const PARAMETER_USE: &str = "typescript.type_parameter.type_use.reference";
pub(super) const PARAMETER_BLOCKED: &str =
    "typescript.type_parameter.unavailable_type_use.reference";

pub(super) fn activates(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence && fact.syntax_kind().as_str() == DEFINITION
        || ordinary_parameter(fact)
}

fn ordinary_parameter(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Declaration
        && fact.syntax_kind().as_str() == "typescript.type_parameter.declaration"
}

#[derive(Clone, Copy)]
enum Target {
    Local(SymbolId),
    Parameter(SymbolId),
    UnavailableParameter,
    Import,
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

#[derive(Clone, Copy)]
struct Name {
    hash: ContentHash,
    local_alias: bool,
    parameter: bool,
}

pub(super) enum Lookup {
    Candidate {
        symbol: SymbolId,
        syntax: &'static str,
    },
    Blocked(&'static str),
    NotLocal,
}

#[derive(Default)]
pub(super) struct Targets {
    bindings: Vec<Binding>,
    names: Vec<Name>,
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
        let mut active = false;
        let mut definitions = 0_usize;
        for fact in facts {
            cancellation.check()?;
            active |= activates(fact);
            if definition(fact) {
                definitions = super::checked_add(definitions, 1)?;
            }
        }
        if !active {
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
        targets.peak(bytes::<Name>(definitions)?)?;
        targets
            .names
            .try_reserve_exact(definitions)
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
            let parameter = ordinary_parameter(declaration);
            if marked || parameter {
                targets.names.push(Name {
                    hash: name,
                    local_alias: marked,
                    parameter,
                });
            }
            let boundary = if parameter {
                parameter_binding_scope(declaration, by_id, cancellation)?
            } else {
                binding_scope(declaration, by_id, cancellation)?.map(|scope| (scope, false))
            };
            let Some((scope, parameter_owner)) = boundary else {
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
            } else if parameter {
                entities
                    .get(&declaration.local_id())
                    .filter(|entity| {
                        entity.record.language == "typescript"
                            && entity.record.kind == EntityKind::TypeParameter
                            && parameter_owner
                    })
                    .map_or(Target::UnavailableParameter, |entity| {
                        Target::Parameter(entity.record.id)
                    })
            } else if kind == EntityKind::TypeAlias {
                Target::GlobalAlias
            } else if kind == EntityKind::Import {
                Target::Import
            } else if kind == EntityKind::TypeParameter {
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
        targets.peak(bytes::<Name>(crate::runtime::sort_scratch_capacity(
            targets.names.len(),
        ))?)?;
        crate::runtime::sort_cancellable_by(&mut targets.names, cancellation, |left, right| {
            left.hash.cmp(&right.hash)
        })?;
        targets.names.dedup_by(|next, retained| {
            if next.hash != retained.hash {
                return false;
            }
            retained.local_alias |= next.local_alias;
            retained.parameter |= next.parameter;
            true
        });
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
                bytes::<Name>(self.names.capacity())?,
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
        {
            return Ok(Lookup::NotLocal);
        }
        let Ok(name) = self
            .names
            .binary_search_by_key(&occurrence.syntactic_text_hash, |name| name.hash)
        else {
            return Ok(Lookup::NotLocal);
        };
        let name = self.names[name];
        if !name.local_alias && !name.parameter {
            return Ok(Lookup::NotLocal);
        }
        let blocked = if name.local_alias {
            BLOCKED
        } else {
            PARAMETER_BLOCKED
        };
        let mut parent = fact.parent();
        for _ in 0..by_id.len() {
            cancellation.check()?;
            let Some(id) = parent else {
                return Ok(Lookup::NotLocal);
            };
            let Some(ancestor) = by_id.get(&id).copied() else {
                return Ok(Lookup::Blocked(blocked));
            };
            if matches!(
                ancestor.kind(),
                SyntaxFactKind::Scope
                    | SyntaxFactKind::Declaration
                    | SyntaxFactKind::Module
                    | SyntaxFactKind::Root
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
                            Target::Local(symbol) => Lookup::Candidate {
                                symbol,
                                syntax: TYPE_USE,
                            },
                            Target::Parameter(symbol) => Lookup::Candidate {
                                symbol,
                                syntax: PARAMETER_USE,
                            },
                            Target::UnavailableParameter => Lookup::Blocked(PARAMETER_BLOCKED),
                            Target::Blocked => Lookup::Blocked(blocked),
                            Target::Import if name.local_alias => Lookup::Blocked(BLOCKED),
                            Target::Import | Target::GlobalAlias | Target::Other => {
                                Lookup::NotLocal
                            }
                        });
                    }
                    bindings => {
                        for binding in bindings {
                            cancellation.check()?;
                            if matches!(
                                binding.target,
                                Target::Parameter(_) | Target::UnavailableParameter
                            ) {
                                return Ok(Lookup::Blocked(PARAMETER_BLOCKED));
                            }
                        }
                        return Ok(if name.local_alias {
                            Lookup::Blocked(BLOCKED)
                        } else {
                            Lookup::NotLocal
                        });
                    }
                }
            }
            parent = ancestor.parent();
        }
        Ok(Lookup::Blocked(blocked))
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

fn parameter_scope(scope: &SyntaxFact) -> bool {
    scope.kind() == SyntaxFactKind::Scope
        && matches!(
            scope.syntax_kind().as_str(),
            "typescript.type_alias.scope"
                | "typescript.interface.scope"
                | "typescript.class.scope"
                | "typescript.abstract_class.scope"
                | "typescript.class_expression.scope"
                | "typescript.function.scope"
                | "typescript.function_signature.scope"
                | "typescript.method.scope"
                | "typescript.method_signature.scope"
                | "typescript.abstract_method.scope"
                | "typescript.lambda.scope"
        )
}

fn parameter_binding_scope(
    declaration: &SyntaxFact,
    by_id: &HashMap<u64, &SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<Option<(u64, bool)>, AdapterError> {
    let mut parent = declaration.parent();
    let mut owner: Option<&SyntaxFact> = None;
    for _ in 0..by_id.len() {
        cancellation.check()?;
        let Some(ancestor) = parent.and_then(|id| by_id.get(&id).copied()) else {
            return Ok(owner.map(|owner| (owner.local_id(), false)));
        };
        if ancestor.kind() == SyntaxFactKind::Scope {
            if parameter_scope(ancestor)
                && owner.is_none_or(|owner| owner.span() == ancestor.span())
            {
                return Ok(Some((ancestor.local_id(), true)));
            }
            // An unsupported owner cannot borrow an outer generic scope or
            // donate a file-level blocker. Its actual declaration only refuses.
            return Ok(owner.map(|owner| (owner.local_id(), false)));
        }
        if ancestor.kind() == SyntaxFactKind::Declaration && owner.is_none() {
            owner = Some(ancestor);
        }
        if matches!(
            ancestor.kind(),
            SyntaxFactKind::Module | SyntaxFactKind::Root
        ) {
            return Ok(owner.map(|owner| (owner.local_id(), false)));
        }
        parent = ancestor.parent();
    }
    Ok(owner.map(|owner| (owner.local_id(), false)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId};
    use rootlight_ir::SourceRef;

    #[test]
    fn unmaterialized_parameter_refuses_only_its_actual_generic_scope() {
        let file = FileId::from_bytes([1; 20]);
        let fact = |id, parent, kind, range: (u64, u64), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                SourceSpan::new(file, range.0, range.1).unwrap(),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let facts = [
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, 80),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Module,
                (0, 80),
                1,
                "typescript.file.module",
            ),
            fact(
                3,
                Some(2),
                SyntaxFactKind::Scope,
                (0, 45),
                2,
                "typescript.type_alias.scope",
            ),
            fact(
                4,
                Some(3),
                SyntaxFactKind::Declaration,
                (0, 45),
                3,
                "typescript.type_alias.declaration",
            ),
            fact(
                5,
                Some(4),
                SyntaxFactKind::Occurrence,
                (5, 6),
                4,
                "typescript.type_identifier.definition",
            ),
            fact(
                6,
                Some(4),
                SyntaxFactKind::Declaration,
                (7, 8),
                4,
                "typescript.type_parameter.declaration",
            ),
            fact(
                7,
                Some(6),
                SyntaxFactKind::Occurrence,
                (7, 8),
                5,
                "typescript.type_identifier.definition",
            ),
            fact(
                8,
                Some(4),
                SyntaxFactKind::Occurrence,
                (20, 21),
                4,
                "typescript.type_identifier.reference",
            ),
            fact(
                9,
                Some(2),
                SyntaxFactKind::Occurrence,
                (60, 61),
                2,
                "typescript.type_identifier.reference",
            ),
        ];
        let by_id = facts.iter().map(|fact| (fact.local_id(), fact)).collect();
        let cancellation = Cancellation::new();
        let targets = Targets::new(
            &facts,
            &by_id,
            &HashMap::new(),
            |span| Ok(if span.start_byte() == 5 { "A" } else { "T" }),
            32,
            || Ok(0),
            65_536,
            &cancellation,
        )
        .unwrap();
        let occurrence = |fact: &SyntaxFact| {
            super::super::unresolved_occurrence(
                fact,
                OccurrenceRole::TypeUse,
                None,
                FactId::from_bytes([4; 20]),
                super::super::confidence(0).unwrap(),
                SourceRef::new(
                    RepositoryId::from_bytes([2; 16]),
                    GenerationId::from_bytes([3; 20]),
                    fact.span(),
                    content_hash(b"source"),
                    None,
                ),
                "T",
            )
            .unwrap()
        };
        assert!(matches!(
            targets
                .lookup(&facts[7], &occurrence(&facts[7]), &by_id, &cancellation)
                .unwrap(),
            Lookup::Blocked(PARAMETER_BLOCKED)
        ));
        assert!(matches!(
            targets
                .lookup(&facts[8], &occurrence(&facts[8]), &by_id, &cancellation)
                .unwrap(),
            Lookup::NotLocal
        ));
        assert!(cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest));
        assert!(matches!(
            targets.lookup(&facts[7], &occurrence(&facts[7]), &by_id, &cancellation),
            Err(AdapterError::Cancelled { .. })
        ));
    }
}
