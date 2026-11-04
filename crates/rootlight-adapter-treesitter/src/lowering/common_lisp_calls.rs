//! Resolve native-certified Common Lisp operator sites to unique written DEFUNs.
//! The join is confined to one unchanged source module; loading, packages,
//! reader effects and runtime function replacement remain unqualified.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::{SymbolId, content_hash};
use rootlight_ir::{
    ContainerRef, EntityKind, FactRef, OccurrenceRecord, OccurrenceRole, OccurrenceTarget,
    RelationEndpoint, RelationPredicate, RelationRecord, SourceRef, SourceSpan,
};

use super::{
    MaterializedEntity, derive_relation_record_id, lexical_reference_relation, provider_failure,
};

pub(super) const CALL_HEAD: &str = "common_lisp.operator.reference";

struct Target<'a> {
    entity: &'a MaterializedEntity,
    definition: SourceSpan,
}

pub(super) struct CallTargets<'a> {
    source: &'a SourceRef,
    module: Option<SymbolId>,
    names: HashMap<String, Option<Target<'a>>>,
    owners: HashSet<SymbolId>,
    admitted_operators: HashSet<u64>,
}

fn same_source(left: &SourceRef, right: &SourceRef) -> bool {
    left.repository() == right.repository()
        && left.generation() == right.generation()
        && left.content_hash() == right.content_hash()
        && left.span().file() == right.span().file()
}

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!$%&*+-./<=>?@^_~".contains(&byte))
}

fn folded_name(name: &str) -> Result<String, AdapterError> {
    let mut folded = String::new();
    folded
        .try_reserve_exact(name.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    folded.extend(name.chars().map(|character| character.to_ascii_uppercase()));
    Ok(folded)
}

fn admitted_operators(
    facts: &HashMap<u64, &SyntaxFact>,
    bytes: &[u8],
    targets: &HashMap<String, Option<Target<'_>>>,
    cancel: &Cancellation,
) -> Result<HashSet<u64>, AdapterError> {
    let mut contexts = Vec::new();
    let mut operators = Vec::new();
    contexts
        .try_reserve(facts.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    operators
        .try_reserve(facts.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    for fact in facts.values() {
        cancel.check()?;
        if fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == "common_lisp.application_context.expression"
        {
            contexts.push(*fact);
        } else if fact.kind() == SyntaxFactKind::Occurrence
            && fact.syntax_kind().as_str() == CALL_HEAD
        {
            operators.push(*fact);
        }
    }
    contexts.sort_unstable_by_key(|fact| {
        (
            fact.span().start_byte(),
            std::cmp::Reverse(fact.span().end_byte()),
        )
    });
    operators.sort_unstable_by_key(|fact| fact.span().start_byte());
    let mut parents: Vec<(SourceSpan, bool)> = Vec::new();
    let mut admitted = HashSet::new();
    parents
        .try_reserve(contexts.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    admitted
        .try_reserve(contexts.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    for context in contexts {
        cancel.check()?;
        let span = context.span();
        while let Some((parent, _)) = parents.last() {
            if parent.start_byte() <= span.start_byte() && parent.end_byte() >= span.end_byte() {
                if *parent == span {
                    return Ok(HashSet::new());
                }
                break;
            }
            if parent.end_byte() > span.start_byte() {
                return Ok(HashSet::new());
            }
            parents.pop();
        }
        let parent_proved = parents.last().is_none_or(|(_, proved)| *proved);
        let at =
            operators.partition_point(|operator| operator.span().start_byte() < span.start_byte());
        let Some(head) = operators
            .get(at)
            .filter(|head| head.span().end_byte() <= span.end_byte())
        else {
            return Ok(HashSet::new());
        };
        let name = usize::try_from(head.span().start_byte())
            .ok()
            .zip(usize::try_from(head.span().end_byte()).ok())
            .and_then(|(start, end)| bytes.get(start..end))
            .and_then(|name| std::str::from_utf8(name).ok());
        let target = if let Some(name) = name.filter(|name| plain_name(name)) {
            targets
                .get(&folded_name(name)?)
                .and_then(Option::as_ref)
                .filter(|target| target.entity.record.canonical_name == name)
        } else {
            None
        };
        // A list inside an unknown application may be macro data. Every such
        // ancestor must independently name a source-owned function before the
        // nested operator acquires invocation authority.
        let proved = parent_proved && target.is_some();
        if proved {
            admitted.insert(head.local_id());
        }
        parents.push((span, proved));
    }
    Ok(admitted)
}

impl<'a> CallTargets<'a> {
    /// Collects complete, source-owned declarations and refuses hidden competitors.
    pub(super) fn new(
        entities: &'a HashMap<u64, MaterializedEntity>,
        facts: &HashMap<u64, &SyntaxFact>,
        source: &'a SourceRef,
        bytes: &[u8],
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut output = Self {
            source,
            module: None,
            names: HashMap::new(),
            owners: HashSet::new(),
            admitted_operators: HashSet::new(),
        };
        for fact in facts.values() {
            cancel.check()?;
            // A conditional, package mutation or hidden definition can change
            // the identity of an otherwise unique written operator.
            if matches!(
                fact.syntax_kind().as_str(),
                "common_lisp.reader_context.expression"
                    | "common_lisp.conditional_selection.expression"
                    | "common_lisp.package_environment.expression"
                    | "common_lisp.unsupported_owner.expression"
                    | "common_lisp.local_macro_context.expression"
                    | "common_lisp.macro.declaration"
            ) {
                return Ok(output);
            }
            if fact.span().file() != source.span().file()
                || fact.span().end_byte() > source.span().end_byte()
            {
                return Ok(output);
            }
        }
        let mut modules = entities.values().filter(|entity| {
            entity.record.language == "common-lisp" && entity.record.kind == EntityKind::Module
        });
        let Some(module) = modules.next() else {
            return Ok(output);
        };
        if modules.next().is_some()
            || module.direct_parent != ContainerRef::File(source.span().file())
            || module.record.repository != source.repository()
            || module.record.generation != source.generation()
            || module.record.evidence.source.as_ref() != Some(source)
        {
            return Ok(output);
        }
        output
            .names
            .try_reserve(entities.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        output
            .owners
            .try_reserve(entities.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for (local_id, entity) in entities {
            cancel.check()?;
            if entity.record.language != "common-lisp"
                || entity.direct_parent != ContainerRef::Entity(module.record.id)
            {
                continue;
            }
            let Some(declaration) = facts.get(local_id).copied() else {
                continue;
            };
            if !matches!(
                declaration.syntax_kind().as_str(),
                "common_lisp.function.declaration"
                    | "common_lisp.macro.declaration"
                    | "common_lisp.generic_function.declaration"
                    | "common_lisp.method.declaration"
            ) {
                continue;
            }
            let name = entity.record.canonical_name.as_str();
            if !plain_name(name) {
                // Escaped spellings may denote the same reader symbol as a
                // plain name; they cannot be ignored as unrelated competitors.
                output.names.clear();
                output.owners.clear();
                return Ok(output);
            }
            let source_owned = entity.record.repository == source.repository()
                && entity.record.generation == source.generation()
                && entity.record.evidence.source.as_ref().is_some_and(|owned| {
                    same_source(owned, source) && owned.span() == declaration.span()
                });
            let definition = entity
                .definition_local_id
                .and_then(|id| facts.get(&id))
                .copied();
            let target = if source_owned
                && entity.record.kind == EntityKind::Function
                && declaration.kind() == SyntaxFactKind::Declaration
                && declaration.syntax_kind().as_str() == "common_lisp.function.declaration"
                && let Some(definition) = definition.filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "common_lisp.name.definition"
                        && fact.span().start_byte() >= declaration.span().start_byte()
                        && fact.span().end_byte() <= declaration.span().end_byte()
                }) {
                output.owners.insert(entity.record.id);
                Some(Target {
                    entity,
                    definition: definition.span(),
                })
            } else {
                None
            };
            output
                .names
                .entry(folded_name(name)?)
                .and_modify(|existing| *existing = None)
                .or_insert(target);
        }
        output.admitted_operators = admitted_operators(facts, bytes, &output.names, cancel)?;
        output.module = Some(module.record.id);
        Ok(output)
    }

    /// Resolves only the certified physical operator within its written owner.
    pub(super) fn resolve(
        &self,
        fact: &SyntaxFact,
        occurrence: &OccurrenceRecord,
        owner: Option<&MaterializedEntity>,
        text: &str,
        cancel: &Cancellation,
    ) -> Result<Option<SymbolId>, AdapterError> {
        cancel.check()?;
        let Some(owner) = owner.filter(|owner| self.owners.contains(&owner.record.id)) else {
            return Ok(None);
        };
        let Some(owner_source) = owner.record.evidence.source.as_ref() else {
            return Ok(None);
        };
        if fact.kind() != SyntaxFactKind::Occurrence
            || fact.syntax_kind().as_str() != CALL_HEAD
            || occurrence.syntax_kind != CALL_HEAD
            || occurrence.role != OccurrenceRole::Reference
            || !self.admitted_operators.contains(&fact.local_id())
            || !matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
            || occurrence.enclosing != Some(owner.record.id)
            || Some(owner.direct_parent) != self.module.map(ContainerRef::Entity)
            || occurrence.repository != self.source.repository()
            || occurrence.generation != self.source.generation()
            || occurrence.file != self.source.span().file()
            || occurrence.provenance != owner.record.provenance
            || occurrence.source.span() != fact.span()
            || !same_source(&occurrence.source, self.source)
            || !same_source(owner_source, self.source)
            || owner_source.span().start_byte() > fact.span().start_byte()
            || owner_source.span().end_byte() < fact.span().end_byte()
            || !plain_name(text)
            || occurrence.syntactic_text_hash != content_hash(text.as_bytes())
        {
            return Ok(None);
        }
        let Some(Some(target)) = self.names.get(&folded_name(text)?) else {
            return Ok(None);
        };
        // Folding finds possible competitors, not reader-dependent equality
        // between distinct written spellings.
        if target.entity.record.canonical_name != text
            || target.entity.record.provenance != occurrence.provenance
            || target.definition.file() != occurrence.file
        {
            return Ok(None);
        }
        Ok(Some(target.entity.record.id))
    }
}

/// Derives a written call edge from the source-owned caller and resolved site.
pub(super) fn call_relation(
    occurrence: &OccurrenceRecord,
    owner: &MaterializedEntity,
    target: SymbolId,
) -> Result<RelationRecord, AdapterError> {
    let mut relation = lexical_reference_relation(occurrence, target)?;
    relation.subject = RelationEndpoint::Entity(owner.record.id);
    relation.predicate = RelationPredicate::Calls;
    relation
        .evidence
        .derivation
        .try_reserve_exact(3)
        .map_err(|_| SinkError::AllocationFailed)?;
    relation.evidence.derivation.extend([
        FactRef::Entity(owner.record.id),
        FactRef::Fact(occurrence.id),
        FactRef::Entity(target),
    ]);
    relation.evidence.derivation.sort_unstable();
    relation.evidence.derivation.dedup();
    relation.id = derive_relation_record_id(&relation)
        .map_err(|_| provider_failure("common-lisp-call-relation-identity"))?;
    Ok(relation)
}
