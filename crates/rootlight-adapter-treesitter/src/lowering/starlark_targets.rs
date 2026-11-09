//! Join native Starlark reference certificates to current written declarations.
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

use super::{MaterializedEntity, starlark};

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
                && label == "starlark.file.root"
                && fact.parent().is_none()
                && span == source.span()
                && span.start_byte() == 0
            {
                roots = roots.saturating_add(1);
            }
            if fact.kind() == SyntaxFactKind::Signature
                && label == "starlark.binding_context.signature"
                && span == source.span()
            {
                file_contexts = file_contexts.saturating_add(1);
                file_context = Some(fact);
            }
            if fact.kind() == SyntaxFactKind::Signature
                && label == "starlark.lexical_context.signature"
            {
                contexts
                    .entry(span)
                    .and_modify(|context| *context = None)
                    .or_insert(Some(fact));
            }
            let witness = match (fact.kind(), label) {
                (SyntaxFactKind::Declaration, "starlark.function.declaration") => Some("function"),
                (SyntaxFactKind::Declaration, "starlark.parameter.declaration") => {
                    Some("parameter")
                }
                (SyntaxFactKind::Declaration, "starlark.variable.declaration") => Some("variable"),
                (SyntaxFactKind::Occurrence, "starlark.name.definition") => Some("definition"),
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
            if entity.record.language == "starlark"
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
            if entity.record.language != "starlark"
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
                EntityKind::Function => ("starlark.function.declaration", "function"),
                EntityKind::Parameter => ("starlark.parameter.declaration", "parameter"),
                EntityKind::Variable => ("starlark.variable.declaration", "variable"),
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
                || definition.syntax_kind().as_str() != "starlark.name.definition"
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
            for fact in facts.iter().filter(|fact| starlark::required(fact)) {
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
                    if let Some(entity) = entities.get(&local) {
                        let Some(evidence) = entity.record.evidence.source.as_ref() else {
                            break;
                        };
                        if entity.record.language != "starlark"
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
                                || parent_fact.syntax_kind().as_str() != "starlark.file.module"
                                || parent_span != source.span()
                                || !file_context
                                    .is_some_and(|context| context.parent() == Some(local))
                                || !root.is_some_and(|root| {
                                    root.kind() == SyntaxFactKind::Root
                                        && root.syntax_kind().as_str() == "starlark.file.root"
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
                    } else if parent_fact.kind() != SyntaxFactKind::Scope
                        || parent_fact.syntax_kind().as_str() != "starlark.function.scope"
                        || !previous.is_some_and(|entity| {
                            entity.record.kind == EntityKind::Function
                                && entity
                                    .record
                                    .evidence
                                    .source
                                    .as_ref()
                                    .is_some_and(|evidence| evidence.span() == parent_span)
                        })
                    {
                        break;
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
        if !starlark::required(fact)
            || occurrence.syntax_kind != fact.syntax_kind().as_str()
            || !matches!(
                occurrence.syntax_kind.as_str(),
                "starlark.module.reference" | "starlark.local.reference"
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
            "starlark.module.reference" => ContainerRef::Entity(module.record.id),
            "starlark.local.reference" if owner != ContainerRef::Entity(module.record.id) => owner,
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
mod tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId};
    use rootlight_ir::{
        AnalysisTier, EntityRecord, EntityVisibility, FactEvidence, SymbolIdentityClaim,
    };

    const TEXT: &str = "def choose(value):\n    local = value\n    return local\n";

    fn source() -> SourceRef {
        SourceRef::new(
            RepositoryId::from_bytes([1; 16]),
            GenerationId::from_bytes([2; 20]),
            SourceSpan::new(FileId::from_bytes([3; 20]), 0, TEXT.len() as u64).unwrap(),
            content_hash(TEXT.as_bytes()),
            None,
        )
    }

    fn at(start: usize, end: usize) -> SourceRef {
        let source = source();
        super::super::source_for_span(
            &source,
            SourceSpan::new(source.span().file(), start as u64, end as u64).unwrap(),
        )
    }

    fn member(
        kind: EntityKind,
        name: &str,
        parent: ContainerRef,
        start: usize,
        end: usize,
        definition: Option<u64>,
    ) -> MaterializedEntity {
        let source = source();
        let mut claim = SymbolIdentityClaim {
            symbol: SymbolId::from_bytes([0; 20]),
            repository: source.repository(),
            language: "starlark".to_owned(),
            kind,
            container: Some(parent),
            container_identity: format!("{parent:?}").into_bytes(),
            declared_identity: name.to_owned(),
            signature_discriminator: Vec::new(),
            build_context_discriminator: Vec::new(),
        };
        claim.symbol = claim.derived_symbol();
        MaterializedEntity {
            record: EntityRecord {
                id: claim.symbol,
                repository: source.repository(),
                generation: source.generation(),
                kind,
                language: "starlark".to_owned(),
                tier: AnalysisTier::TierD,
                canonical_name: name.to_owned(),
                display_name: name.to_owned(),
                qualified_name: name.to_owned(),
                container: Some(parent),
                visibility: EntityVisibility::Unknown,
                flags: Vec::new(),
                provenance: FactId::from_bytes([4; 20]),
                evidence: FactEvidence {
                    source: Some(at(start, end)),
                    derivation: Vec::new(),
                },
            },
            identity_claim: claim,
            direct_parent: parent,
            identity_guard: [0; 32],
            definition_local_id: definition,
            signature_evidence: None,
            signature_span: None,
        }
    }

    fn entities() -> HashMap<u64, MaterializedEntity> {
        let module = member(
            EntityKind::Module,
            "written.bzl",
            ContainerRef::File(source().span().file()),
            0,
            TEXT.len(),
            None,
        );
        let function = member(
            EntityKind::Function,
            "choose",
            ContainerRef::Entity(module.record.id),
            0,
            53,
            Some(7),
        );
        let parameter = member(
            EntityKind::Parameter,
            "value",
            ContainerRef::Entity(function.record.id),
            11,
            16,
            Some(9),
        );
        let local = member(
            EntityKind::Variable,
            "local",
            ContainerRef::Entity(function.record.id),
            23,
            36,
            Some(10),
        );
        HashMap::from([(5, module), (2, function), (8, parameter), (11, local)])
    }

    fn fact(
        id: u64,
        parent: Option<u64>,
        kind: SyntaxFactKind,
        start: usize,
        end: usize,
        label: &str,
    ) -> SyntaxFact {
        SyntaxFact::new(
            id,
            parent,
            kind,
            at(start, end).span(),
            1,
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    fn facts() -> Vec<SyntaxFact> {
        vec![
            fact(
                1,
                Some(2),
                SyntaxFactKind::Signature,
                0,
                23,
                "starlark.header.signature",
            ),
            fact(
                2,
                Some(3),
                SyntaxFactKind::Declaration,
                0,
                53,
                "starlark.function.declaration",
            ),
            fact(
                3,
                Some(5),
                SyntaxFactKind::Scope,
                0,
                53,
                "starlark.function.scope",
            ),
            fact(4, None, SyntaxFactKind::Root, 0, 54, "starlark.file.root"),
            fact(
                5,
                Some(4),
                SyntaxFactKind::Module,
                0,
                54,
                "starlark.file.module",
            ),
            fact(
                6,
                Some(5),
                SyntaxFactKind::Signature,
                0,
                54,
                "starlark.binding_context.signature",
            ),
            fact(
                7,
                Some(2),
                SyntaxFactKind::Occurrence,
                4,
                10,
                "starlark.name.definition",
            ),
            fact(
                8,
                Some(2),
                SyntaxFactKind::Declaration,
                11,
                16,
                "starlark.parameter.declaration",
            ),
            fact(
                9,
                Some(8),
                SyntaxFactKind::Occurrence,
                11,
                16,
                "starlark.name.definition",
            ),
            fact(
                10,
                Some(11),
                SyntaxFactKind::Occurrence,
                23,
                28,
                "starlark.name.definition",
            ),
            fact(
                11,
                Some(2),
                SyntaxFactKind::Declaration,
                23,
                36,
                "starlark.variable.declaration",
            ),
            fact(
                12,
                Some(11),
                SyntaxFactKind::Occurrence,
                31,
                36,
                "starlark.local.reference",
            ),
            fact(
                13,
                Some(2),
                SyntaxFactKind::Occurrence,
                48,
                53,
                "starlark.local.reference",
            ),
            fact(
                14,
                Some(2),
                SyntaxFactKind::Signature,
                0,
                53,
                "starlark.lexical_context.signature",
            ),
        ]
    }

    fn text(span: SourceSpan) -> &'static str {
        &TEXT
            [usize::try_from(span.start_byte()).unwrap()..usize::try_from(span.end_byte()).unwrap()]
    }

    fn site(fact: &SyntaxFact, enclosing: SymbolId) -> OccurrenceRecord {
        let text = text(fact.span());
        let source = super::super::source_for_span(&source(), fact.span());
        OccurrenceRecord {
            id: FactId::from_bytes([5; 20]),
            repository: source.repository(),
            generation: source.generation(),
            file: source.span().file(),
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: Some(enclosing),
            target: OccurrenceTarget::Unresolved {
                text_hash: content_hash(text.as_bytes()),
            },
            syntactic_text_hash: content_hash(text.as_bytes()),
            syntax_kind: fact.syntax_kind().as_str().to_owned(),
            provenance: FactId::from_bytes([4; 20]),
            confidence: rootlight_ir::Confidence::new(850).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        }
    }

    fn resolve(
        input: &[SyntaxFact],
        records: &HashMap<u64, MaterializedEntity>,
        id: u64,
        enclosing: u64,
    ) -> Option<SymbolId> {
        let source = source();
        let fact = input.iter().find(|fact| fact.local_id() == id).unwrap();
        let targets = Targets::new(
            input,
            records,
            &source,
            |span| Ok(text(span)),
            Ok,
            &Cancellation::new(),
        )
        .unwrap();
        let site = site(fact, records[&enclosing].record.id);
        targets
            .resolve(
                fact,
                fact.span(),
                &site,
                records.get(&enclosing),
                text(fact.span()),
                &Cancellation::new(),
            )
            .unwrap()
    }

    #[test]
    fn initializer_reference_follows_exact_variable_to_function_ancestry() {
        let input = facts();
        let records = entities();
        assert_eq!(
            resolve(&input, &records, 12, 11),
            Some(records[&8].record.id)
        );
        assert_eq!(
            resolve(&input, &records, 13, 2),
            Some(records[&11].record.id)
        );
        assert_eq!(
            resolve(&input, &records, 12, 2),
            None,
            "the actual nearest entity remains part of the proof"
        );
    }

    #[test]
    fn missing_duplicate_foreign_or_cyclic_context_cannot_authorize_local_targets() {
        for case in 0..11 {
            let mut input = facts();
            let mut records = entities();
            match case {
                0 => input.retain(|fact| fact.local_id() != 14),
                1 => input.push(fact(
                    15,
                    Some(2),
                    SyntaxFactKind::Signature,
                    0,
                    53,
                    "starlark.lexical_context.signature",
                )),
                2 => input.push(
                    input
                        .iter()
                        .find(|fact| fact.local_id() == 2)
                        .unwrap()
                        .clone(),
                ),
                3 => {
                    let index = input.iter().position(|fact| fact.local_id() == 3).unwrap();
                    input[index] = fact(
                        3,
                        Some(3),
                        SyntaxFactKind::Scope,
                        0,
                        53,
                        "starlark.function.scope",
                    );
                }
                4 => records.get_mut(&2).unwrap().record.language = "python".to_owned(),
                5 => {
                    let wrong = records[&5].record.id;
                    records.get_mut(&11).unwrap().direct_parent = ContainerRef::Entity(wrong);
                }
                6 => {
                    records.get_mut(&2).unwrap().record.evidence.source = Some(SourceRef::new(
                        source().repository(),
                        GenerationId::from_bytes([9; 20]),
                        at(0, 53).span(),
                        source().content_hash(),
                        None,
                    ))
                }
                7 => {
                    let index = input.iter().position(|fact| fact.local_id() == 7).unwrap();
                    input[index] = fact(
                        7,
                        Some(5),
                        SyntaxFactKind::Occurrence,
                        4,
                        10,
                        "starlark.name.definition",
                    );
                }
                8 => input.retain(|fact| fact.local_id() != 6),
                9 => {
                    let index = input.iter().position(|fact| fact.local_id() == 14).unwrap();
                    input[index] = fact(
                        14,
                        Some(5),
                        SyntaxFactKind::Signature,
                        0,
                        53,
                        "starlark.lexical_context.signature",
                    );
                }
                _ => {
                    let index = input.iter().position(|fact| fact.local_id() == 6).unwrap();
                    input[index] = fact(
                        6,
                        Some(2),
                        SyntaxFactKind::Signature,
                        0,
                        54,
                        "starlark.binding_context.signature",
                    );
                }
            }
            assert_eq!(resolve(&input, &records, 12, 11), None, "case={case}");
        }
    }

    #[test]
    fn exact_definition_parent_and_source_witnesses_remain_required() {
        for case in 0..4 {
            let mut input = facts();
            let mut records = entities();
            match case {
                0 => {
                    let index = input.iter().position(|fact| fact.local_id() == 9).unwrap();
                    input[index] = fact(
                        9,
                        Some(2),
                        SyntaxFactKind::Occurrence,
                        11,
                        16,
                        "starlark.name.definition",
                    );
                }
                1 => records.get_mut(&8).unwrap().definition_local_id = None,
                2 => input.push(fact(
                    15,
                    Some(8),
                    SyntaxFactKind::Occurrence,
                    11,
                    16,
                    "starlark.name.definition",
                )),
                _ => records.get_mut(&8).unwrap().record.canonical_name = "other".to_owned(),
            }
            assert_eq!(resolve(&input, &records, 12, 11), None, "case={case}");
        }
    }

    #[test]
    fn foreign_or_missing_nonmaterialized_ancestry_cannot_bridge_a_local_reference() {
        let original = facts();
        let original_records = entities();
        assert_eq!(
            resolve(&original, &original_records, 12, 11),
            Some(original_records[&8].record.id)
        );
        assert_eq!(
            resolve(&original, &original_records, 13, 2),
            Some(original_records[&11].record.id)
        );
        for case in 0..4 {
            let mut input = facts();
            let mut records = entities();
            let index = input.iter().position(|fact| fact.local_id() == 3).unwrap();
            match case {
                0 => {
                    input[index] = fact(
                        3,
                        Some(5),
                        SyntaxFactKind::Scope,
                        0,
                        53,
                        "javascript.function.scope",
                    )
                }
                1 => {
                    input[index] = fact(
                        3,
                        Some(5),
                        SyntaxFactKind::Signature,
                        0,
                        53,
                        "starlark.function.scope",
                    )
                }
                2 => {
                    input[index] = fact(
                        3,
                        Some(5),
                        SyntaxFactKind::Scope,
                        0,
                        54,
                        "starlark.function.scope",
                    )
                }
                _ => {
                    records.remove(&11);
                }
            }
            assert_eq!(
                resolve(&input, &records, 12, if case == 3 { 2 } else { 11 }),
                None,
                "case={case}"
            );
        }
    }
}
