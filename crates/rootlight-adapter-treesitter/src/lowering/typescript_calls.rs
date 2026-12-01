//! Materialize native-proven calls without dynamic name scoring.
//! The query proof covers binders and writes throughout the module. Block-local
//! constructions also require both native facts to share one physical block.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::{FileId, SymbolId};
use rootlight_ir::{
    ContainerRef, EntityKind, FactRef, OccurrenceRecord, OccurrenceRole, OccurrenceTarget,
    RelationEndpoint, RelationPredicate, RelationRecord, SourceSpan,
};

use super::{
    MaterializedEntity, derive_relation_record_id, lexical_reference_relation, provider_failure,
};

pub(super) const CONSTRUCTOR: &str = "typescript.direct_module_constructor.call";
pub(super) const FUNCTION_CONSTRUCTOR: &str = "typescript.direct_module_function_constructor.call";
pub(super) const BLOCK_CONSTRUCTOR: &str = "typescript.direct_block_constructor.call";
pub(super) const BLOCK_FUNCTION_CONSTRUCTOR: &str =
    "typescript.direct_block_function_constructor.call";
pub(super) const UNPROVED_CONSTRUCTOR: &str = "typescript.unproved_constructor.call";
pub(super) const IMMEDIATE_CALL: &str = "ecmascript.immediate_function.call";
pub(super) const IMMEDIATE_FUNCTION: &str = "ecmascript.immediate_function.declaration";

pub(super) fn immediate_operand(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "ecmascript.immediate_callee_operand.signature"
}

#[derive(Default)]
pub(super) struct ImmediateCalls {
    sites: HashMap<(FileId, u64), Option<(SourceSpan, SymbolId)>>,
}

impl ImmediateCalls {
    pub(super) fn new(
        entities: &HashMap<u64, MaterializedEntity>,
        facts: &HashMap<u64, &SyntaxFact>,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut operands = Vec::new();
        for fact in facts.values() {
            cancellation.check()?;
            if immediate_operand(fact) {
                operands
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                operands.push(fact.span());
            }
        }
        let mut callables = HashMap::new();
        for (id, entity) in entities {
            cancellation.check()?;
            if entity.record.kind != EntityKind::Function {
                continue;
            }
            let Some(fact) = facts.get(id).filter(|fact| {
                matches!(
                    fact.syntax_kind().as_str(),
                    IMMEDIATE_FUNCTION
                        | "javascript.function.declaration"
                        | "typescript.function.declaration"
                )
            }) else {
                continue;
            };
            let span = fact.span();
            callables
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            callables
                .entry((span.file(), span.start_byte()))
                .and_modify(|alternative| *alternative = None)
                .or_insert(Some((span, entity.record.id)));
        }
        let mut result = Self::default();
        result
            .sites
            .try_reserve(operands.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for suffix in operands {
            cancellation.check()?;
            let target = callables
                .get(&(suffix.file(), suffix.start_byte()))
                .copied()
                .flatten()
                .filter(|(callable, _)| callable.end_byte() <= suffix.end_byte());
            result
                .sites
                .entry((suffix.file(), suffix.end_byte()))
                .and_modify(|alternative| *alternative = None)
                .or_insert(target);
        }
        Ok(result)
    }

    pub(super) fn target(&self, fact: &SyntaxFact) -> Option<SymbolId> {
        let callee = fact.span();
        let (callable, symbol) = self
            .sites
            .get(&(callee.file(), callee.end_byte()))
            .copied()
            .flatten()?;
        (callee.start_byte() <= callable.start_byte()).then_some(symbol)
    }
}

pub(super) fn is_constructor(label: &str) -> bool {
    matches!(label, CONSTRUCTOR | FUNCTION_CONSTRUCTOR) || is_block_constructor(label)
}

pub(super) fn is_block_constructor(label: &str) -> bool {
    matches!(label, BLOCK_CONSTRUCTOR | BLOCK_FUNCTION_CONSTRUCTOR)
}

pub(super) fn target_kind(label: &str) -> Option<EntityKind> {
    match label {
        "typescript.direct_module_call.call"
        | "typescript.direct_module_call_site.call"
        | FUNCTION_CONSTRUCTOR
        | BLOCK_FUNCTION_CONSTRUCTOR => Some(EntityKind::Function),
        CONSTRUCTOR | BLOCK_CONSTRUCTOR => Some(EntityKind::Class),
        _ => None,
    }
}

pub(super) struct CallTargets<'a> {
    names: HashMap<(EntityKind, &'a str), Option<SymbolId>>,
    block_names: HashMap<(EntityKind, &'a str), Option<(SymbolId, u64)>>,
}

impl<'a> CallTargets<'a> {
    pub(super) fn new(
        entities: &'a HashMap<u64, MaterializedEntity>,
        block_constructors: bool,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut names = HashMap::new();
        names
            .try_reserve(entities.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        let mut block_names = HashMap::new();
        let mut modules = HashSet::new();
        modules
            .try_reserve(entities.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for entity in entities.values() {
            cancellation.check()?;
            if entity.record.language == "typescript" && entity.record.kind == EntityKind::Module {
                modules.insert(entity.record.id);
            }
        }
        for (&fact, entity) in entities {
            cancellation.check()?;
            if entity.record.language != "typescript"
                || !matches!(entity.record.kind, EntityKind::Function | EntityKind::Class)
            {
                continue;
            }
            if block_constructors {
                block_names
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                block_names
                    .entry((entity.record.kind, entity.record.canonical_name.as_str()))
                    .and_modify(|existing| *existing = None)
                    .or_insert(Some((entity.record.id, fact)));
            }
            let ContainerRef::Entity(parent) = entity.direct_parent else {
                continue;
            };
            if !modules.contains(&parent) {
                continue;
            }
            names
                .entry((entity.record.kind, entity.record.canonical_name.as_str()))
                .and_modify(|existing| {
                    if *existing != Some(entity.record.id) {
                        *existing = None;
                    }
                })
                .or_insert(Some(entity.record.id));
        }
        Ok(Self { names, block_names })
    }

    pub(super) fn resolve(
        &self,
        kind: EntityKind,
        name: &str,
        cancellation: &Cancellation,
    ) -> Result<Option<SymbolId>, AdapterError> {
        cancellation.check()?;
        Ok(self.names.get(&(kind, name)).copied().flatten())
    }

    /// Join the written target and invocation to one retained parser statement block.
    pub(super) fn resolve_block(
        &self,
        kind: EntityKind,
        name: &str,
        call: &SyntaxFact,
        facts: &HashMap<u64, &SyntaxFact>,
        cancellation: &Cancellation,
    ) -> Result<Option<SymbolId>, AdapterError> {
        cancellation.check()?;
        let Some((symbol, declaration)) = self.block_names.get(&(kind, name)).copied().flatten()
        else {
            return Ok(None);
        };
        let expected = if kind == EntityKind::Class {
            "typescript.class.declaration"
        } else {
            "typescript.function.declaration"
        };
        let Some(declaration) = facts.get(&declaration).copied().filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == expected
                && fact.span().file() == call.span().file()
                && fact.span().end_byte() <= call.span().start_byte()
        }) else {
            return Ok(None);
        };
        let Some(block) = containing_block(declaration, facts, cancellation)? else {
            return Ok(None);
        };
        Ok((containing_block(call, facts, cancellation)? == Some(block)).then_some(symbol))
    }
}

fn containing_block(
    fact: &SyntaxFact,
    facts: &HashMap<u64, &SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<Option<u64>, AdapterError> {
    let mut child = fact;
    for _ in 0..facts.len() {
        cancellation.check()?;
        let Some(parent) = child.parent().and_then(|id| facts.get(&id)).copied() else {
            return Ok(None);
        };
        if parent.depth() >= child.depth()
            || parent.span().file() != child.span().file()
            || parent.span().start_byte() > child.span().start_byte()
            || parent.span().end_byte() < child.span().end_byte()
        {
            return Ok(None);
        }
        if parent.kind() == SyntaxFactKind::Scope
            && parent.syntax_kind().as_str() == "typescript.block.scope"
        {
            return Ok(Some(parent.local_id()));
        }
        child = parent;
    }
    Ok(None)
}

/// Verify the materialized Function is the call's own native declaration.
/// Lexical enclosure alone can cross an anonymous callable boundary.
pub(super) fn owns_call(
    call: &SyntaxFact,
    owner: u64,
    facts: &HashMap<u64, &SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    if call.syntax_kind().as_str() != "typescript.direct_module_call.call" {
        return Ok(false);
    }
    let Some(declaration) = facts.get(&owner).copied().filter(|fact| {
        fact.kind() == SyntaxFactKind::Declaration
            && fact.syntax_kind().as_str() == "typescript.function.declaration"
    }) else {
        return Ok(false);
    };
    let Some(scope) = declaration.parent().and_then(|id| facts.get(&id)).copied() else {
        return Ok(false);
    };
    if scope.kind() != SyntaxFactKind::Scope
        || scope.syntax_kind().as_str() != "typescript.function.scope"
        || scope.span() != declaration.span()
        || scope.depth() >= declaration.depth()
    {
        return Ok(false);
    }
    let mut child = call;
    for _ in 0..facts.len() {
        cancellation.check()?;
        let Some(parent) = child.parent().and_then(|id| facts.get(&id)).copied() else {
            return Ok(false);
        };
        if parent.depth() >= child.depth()
            || parent.span().file() != child.span().file()
            || parent.span().start_byte() > child.span().start_byte()
            || parent.span().end_byte() < child.span().end_byte()
        {
            return Ok(false);
        }
        if parent.local_id() == owner {
            return Ok(true);
        }
        if parent.kind() != SyntaxFactKind::Scope
            || !matches!(
                parent.syntax_kind().as_str(),
                "typescript.block.scope"
                    | "typescript.for.scope"
                    | "typescript.catch.scope"
                    | "typescript.switch.scope"
                    | "typescript.object.scope"
            )
        {
            return Ok(false);
        }
        child = parent;
    }
    Ok(false)
}

/// Emit only the resolved native-proven call, with canonical proof before identity.
/// Failed allocation and cancellation propagate before the caller publishes it.
pub(super) fn call_relation(
    occurrence: &OccurrenceRecord,
    owner: Option<&MaterializedEntity>,
    symbol: SymbolId,
    cancellation: &Cancellation,
) -> Result<Option<RelationRecord>, AdapterError> {
    cancellation.check()?;
    if (target_kind(occurrence.syntax_kind.as_str()).is_none()
        && occurrence.syntax_kind != super::bound_function_constructors::CALL
        && occurrence.syntax_kind != IMMEDIATE_CALL)
        || occurrence.role != OccurrenceRole::CallSite
        || occurrence.target != (OccurrenceTarget::Resolved { symbol })
    {
        return Ok(None);
    }
    let caller = owner.filter(|owner| {
        occurrence.syntax_kind == "typescript.direct_module_call.call"
            && owner.record.language == "typescript"
            && owner.record.kind == EntityKind::Function
            && occurrence.enclosing == Some(owner.record.id)
    });
    let mut relation = lexical_reference_relation(occurrence, symbol)?;
    relation.predicate = RelationPredicate::Calls;
    relation
        .evidence
        .derivation
        .try_reserve_exact(if caller.is_some() { 3 } else { 2 })
        .map_err(|_| SinkError::AllocationFailed)?;
    if let Some(caller) = caller {
        relation.subject = RelationEndpoint::Entity(caller.record.id);
        relation
            .evidence
            .derivation
            .push(FactRef::Entity(caller.record.id));
    }
    relation
        .evidence
        .derivation
        .extend([FactRef::Fact(occurrence.id), FactRef::Entity(symbol)]);
    relation.evidence.derivation.sort_unstable();
    relation.evidence.derivation.dedup();
    relation.id = derive_relation_record_id(&relation)
        .map_err(|_| provider_failure("typescript-direct-call-identity"))?;
    cancellation.check()?;
    Ok(Some(relation))
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path, sync::Arc};

    use super::call_relation;
    use crate::lowering::*;
    use rootlight_adapter_sdk::{
        BatchThresholds, GenerationBoundSnapshot, LanguageId, StreamLimits,
    };
    use rootlight_ids::{GenerationId, derive_repository};
    use rootlight_ir::BuildContextIdentity;
    use rootlight_vfs::{RelativePath, RepositoryRoot};

    fn limits(ir: IrLimits) -> AnalysisLimits {
        let stream = StreamLimits::new(
            128,
            16_384,
            16 * 1024 * 1024,
            128,
            128 * 1024,
            4 * 1024 * 1024,
            BatchThresholds::new(128, 1024 * 1024, 32, 128 * 1024).unwrap(),
        )
        .unwrap();
        AnalysisLimits::new(
            1024 * 1024,
            16_384,
            128,
            32,
            16 * 1024 * 1024,
            stream.clone(),
            stream,
            ir,
        )
        .unwrap()
    }

    #[test]
    fn ownerless_call_keeps_site_identity_and_requires_the_native_target() {
        let repository = derive_repository(b"typescript-ownerless-call").id();
        let generation = GenerationId::from_bytes([9; 20]);
        let file = FileId::from_bytes([3; 20]);
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 27, 33).unwrap(),
            content_hash(b"export function target(){} target()"),
            None,
        );
        let target = SymbolId::from_bytes([4; 20]);
        let mut occurrence = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::CallSite,
            enclosing: None,
            target: OccurrenceTarget::Resolved { symbol: target },
            syntactic_text_hash: content_hash(b"target"),
            syntax_kind: "typescript.direct_module_call.call".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(SYNTAX_CONFIDENCE).unwrap(),
            evidence: direct_evidence(source.clone()),
        };
        occurrence.id = derive_occurrence_record_id(&occurrence).unwrap();
        let cancellation = Cancellation::new();
        let relation = call_relation(&occurrence, None, target, &cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(
            relation.subject,
            RelationEndpoint::Occurrence(occurrence.id)
        );
        assert_eq!(relation.object, RelationEndpoint::Entity(target));
        assert_eq!(relation.predicate, RelationPredicate::Calls);
        assert_eq!(relation.evidence.source, Some(source));
        let mut expected = vec![FactRef::Fact(occurrence.id), FactRef::Entity(target)];
        expected.sort_unstable();
        assert_eq!(relation.evidence.derivation, expected);
        assert_eq!(relation.id, derive_relation_record_id(&relation).unwrap());
        assert!(
            call_relation(
                &occurrence,
                None,
                SymbolId::from_bytes([6; 20]),
                &cancellation
            )
            .unwrap()
            .is_none()
        );
        occurrence.role = OccurrenceRole::Reference;
        assert!(
            call_relation(&occurrence, None, target, &cancellation)
                .unwrap()
                .is_none()
        );
        cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(call_relation(&occurrence, None, target, &cancellation).is_err());
    }

    #[test]
    fn native_module_call_preflight_reserves_relation_and_three_proof_parents() {
        let source = "export function target(value:unknown){return value} export function caller(){return target(1)}";
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("module.ts"), source).unwrap();
        let repository = derive_repository(b"typescript-module-capacity").id();
        let root = RepositoryRoot::open(repository, directory.path()).unwrap();
        let snapshot = root
            .snapshot(
                &RelativePath::parse(Path::new("module.ts")).unwrap(),
                1024 * 1024,
            )
            .unwrap();
        let source_ref = SourceRef::new(
            repository,
            GenerationId::from_bytes([9; 20]),
            SourceSpan::new(snapshot.file(), 0, u64::try_from(source.len()).unwrap()).unwrap(),
            snapshot.content_hash(),
            None,
        );
        let provider = crate::TreeSitterProvider::new(
            crate::RuntimeConfig::new(
                1024 * 1024,
                16_384,
                128,
                32,
                64,
                1,
                16 * 1024 * 1024,
                crate::ParserSettings::new(4096).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let producer =
            ProducerIdentity::new("typescript-module-capacity", "1.0", content_hash(b"test"))
                .unwrap();
        let analyzer = TreeSitterAnalyzer::new(
            Arc::new(provider),
            producer.clone(),
            LanguageId::new("typescript").unwrap(),
            "native-module-capacity",
            content_hash(b"capacity-binary"),
        )
        .unwrap();
        let parse_limits = limits(IrLimits::default());
        let request = AnalysisRequest::new(
            GenerationBoundSnapshot::new(&snapshot, &source_ref).unwrap(),
            LanguageId::new("typescript").unwrap(),
            AnalysisTier::TierD,
            BuildContextIdentity::new(content_hash(b"capacity-build")),
            &parse_limits,
        )
        .unwrap()
        .with_generated_status(false);
        let cancellation = Cancellation::new();
        let parsed = analyzer.parse_request(&request, &cancellation).unwrap();
        assert_eq!(
            parsed.report().coverage().status(),
            CoverageStatus::Complete
        );
        assert_eq!(
            parsed
                .facts()
                .iter()
                .filter(|fact| fact.syntax_kind().as_str() == "typescript.direct_module_call.call")
                .count(),
            1
        );
        let entity_count = parsed
            .facts()
            .iter()
            .filter(|fact| structural_entity_kind(fact).is_some())
            .count();
        let native_uses = parsed
            .facts()
            .iter()
            .filter(|fact| super::super::occurrence_role(fact).is_some())
            .count();
        let reads = parsed
            .facts()
            .iter()
            .filter(|fact| super::super::occurrence_role(fact) == Some(OccurrenceRole::Read))
            .count();
        assert_eq!(reads, 2);
        assert_eq!(native_uses - reads, 3);
        let relation_reservation = entity_count + native_uses;
        for per_record in [true, false] {
            let mut ir = IrLimits::default();
            if per_record {
                ir.max_nested_items_per_record = 2;
            } else {
                ir.max_relations = relation_reservation - 1;
            }
            let budget = limits(ir);
            let request = AnalysisRequest::new(
                GenerationBoundSnapshot::new(&snapshot, &source_ref).unwrap(),
                LanguageId::new("typescript").unwrap(),
                AnalysisTier::TierD,
                BuildContextIdentity::new(content_hash(b"capacity-build")),
                &budget,
            )
            .unwrap()
            .with_generated_status(false);
            let rejected = preflight_lowering_limits(
                &request,
                &parsed,
                &producer,
                "native-module-capacity",
                &[],
                &cancellation,
            );
            if per_record {
                assert!(matches!(
                    rejected,
                    Err(AdapterError::Sink(SinkError::StreamLimit {
                        resource: ResourceKind::NestedItems,
                        observed: 3,
                        limit: 2
                    }))
                ));
            } else {
                assert!(
                    matches!(rejected, Err(AdapterError::Sink(SinkError::StreamLimit {resource: ResourceKind::Records, observed, limit})) if observed == relation_reservation && limit + 1 == relation_reservation)
                );
            }
        }
        let mut ir = IrLimits::default();
        ir.max_nested_items_per_record = 3;
        ir.max_relations = relation_reservation;
        let exact_budget = limits(ir);
        let exact_request = AnalysisRequest::new(
            GenerationBoundSnapshot::new(&snapshot, &source_ref).unwrap(),
            LanguageId::new("typescript").unwrap(),
            AnalysisTier::TierD,
            BuildContextIdentity::new(content_hash(b"capacity-build")),
            &exact_budget,
        )
        .unwrap()
        .with_generated_status(false);
        preflight_lowering_limits(
            &exact_request,
            &parsed,
            &producer,
            "native-module-capacity",
            &[],
            &cancellation,
        )
        .unwrap();
    }
}
