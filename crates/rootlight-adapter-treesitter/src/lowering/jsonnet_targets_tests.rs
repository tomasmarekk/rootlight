//! Exact synthetic current-source witnesses exercise the target join separately
//! from native analyzer fixtures, which establish the producer boundary.

use super::*;
use rootlight_adapter_sdk::SyntaxKindLabel;
use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId};
use rootlight_ir::{
    AnalysisTier, EntityRecord, EntityVisibility, FactEvidence, SymbolIdentityClaim,
};

const TEXT: &str = "local choose(value) = local selected = value; selected; choose(1)";

fn source() -> SourceRef {
    SourceRef::new(
        RepositoryId::from_bytes([1; 16]),
        GenerationId::from_bytes([2; 20]),
        SourceSpan::new(
            FileId::from_bytes([3; 20]),
            0,
            u64::try_from(TEXT.len()).unwrap(),
        )
        .unwrap(),
        content_hash(TEXT.as_bytes()),
        None,
    )
}

fn at(start: usize, end: usize) -> SourceRef {
    let source = source();
    super::super::source_for_span(
        &source,
        SourceSpan::new(
            source.span().file(),
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
        .unwrap(),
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
        language: "jsonnet".to_owned(),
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
            language: "jsonnet".to_owned(),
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

fn end_function() -> usize {
    TEXT.find("; choose(").unwrap()
}
fn start_local() -> usize {
    TEXT.find("selected =").unwrap()
}
fn start_use() -> usize {
    TEXT.find("= value").unwrap() + 2
}
fn start_return() -> usize {
    TEXT.rfind("selected").unwrap()
}

fn facts() -> Vec<SyntaxFact> {
    let end = end_function();
    let local = start_local();
    let used = start_use();
    let returned = start_return();
    vec![
        fact(
            1,
            Some(2),
            SyntaxFactKind::Signature,
            6,
            TEXT.find("local selected").unwrap(),
            "jsonnet.header.signature",
        ),
        fact(
            2,
            Some(3),
            SyntaxFactKind::Declaration,
            6,
            end,
            "jsonnet.function.declaration",
        ),
        fact(
            3,
            Some(5),
            SyntaxFactKind::Scope,
            6,
            end,
            "jsonnet.function.scope",
        ),
        fact(
            4,
            None,
            SyntaxFactKind::Root,
            0,
            TEXT.len(),
            "jsonnet.file.root",
        ),
        fact(
            5,
            Some(4),
            SyntaxFactKind::Module,
            0,
            TEXT.len(),
            "jsonnet.file.module",
        ),
        fact(
            6,
            Some(5),
            SyntaxFactKind::Signature,
            0,
            TEXT.len(),
            "jsonnet.binding_context.signature",
        ),
        fact(
            7,
            Some(2),
            SyntaxFactKind::Occurrence,
            6,
            12,
            "jsonnet.name.definition",
        ),
        fact(
            8,
            Some(2),
            SyntaxFactKind::Declaration,
            13,
            18,
            "jsonnet.parameter.declaration",
        ),
        fact(
            9,
            Some(8),
            SyntaxFactKind::Occurrence,
            13,
            18,
            "jsonnet.name.definition",
        ),
        fact(
            10,
            Some(11),
            SyntaxFactKind::Occurrence,
            local,
            local + 8,
            "jsonnet.name.definition",
        ),
        fact(
            11,
            Some(2),
            SyntaxFactKind::Declaration,
            local,
            used + 5,
            "jsonnet.variable.declaration",
        ),
        fact(
            12,
            Some(11),
            SyntaxFactKind::Occurrence,
            used,
            used + 5,
            "jsonnet.local.reference",
        ),
        fact(
            13,
            Some(2),
            SyntaxFactKind::Occurrence,
            returned,
            returned + 8,
            "jsonnet.local.reference",
        ),
        fact(
            14,
            Some(2),
            SyntaxFactKind::Signature,
            6,
            end,
            "jsonnet.lexical_context.signature",
        ),
        fact(
            15,
            Some(5),
            SyntaxFactKind::Occurrence,
            end + 2,
            end + 8,
            "jsonnet.module.reference",
        ),
    ]
}

fn entities() -> HashMap<u64, MaterializedEntity> {
    let module = member(
        EntityKind::Module,
        "written.jsonnet",
        ContainerRef::File(source().span().file()),
        0,
        TEXT.len(),
        None,
    );
    let function = member(
        EntityKind::Function,
        "choose",
        ContainerRef::Entity(module.record.id),
        6,
        end_function(),
        Some(7),
    );
    let parameter = member(
        EntityKind::Parameter,
        "value",
        ContainerRef::Entity(function.record.id),
        13,
        18,
        Some(9),
    );
    let selected = member(
        EntityKind::Variable,
        "selected",
        ContainerRef::Entity(function.record.id),
        start_local(),
        start_use() + 5,
        Some(10),
    );
    HashMap::from([(5, module), (2, function), (8, parameter), (11, selected)])
}

fn text(span: SourceSpan) -> &'static str {
    &TEXT[usize::try_from(span.start_byte()).unwrap()..usize::try_from(span.end_byte()).unwrap()]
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
    targets
        .resolve(
            fact,
            fact.span(),
            &site(fact, records[&enclosing].record.id),
            records.get(&enclosing),
            text(fact.span()),
            &Cancellation::new(),
        )
        .unwrap()
}

#[test]
fn exact_initializer_ancestry_and_module_function_value_reads_resolve() {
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
        resolve(&input, &records, 15, 5),
        Some(records[&2].record.id)
    );
    assert_eq!(resolve(&input, &records, 12, 2), None);
}

#[test]
fn missing_duplicate_foreign_or_cyclic_witnesses_cannot_authorize_local_reads() {
    for case in 0..12 {
        let mut input = facts();
        let mut records = entities();
        match case {
            0 => input.retain(|fact| fact.local_id() != 14),
            1 => input.push(fact(
                16,
                Some(2),
                SyntaxFactKind::Signature,
                6,
                end_function(),
                "jsonnet.lexical_context.signature",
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
                    6,
                    end_function(),
                    "jsonnet.function.scope",
                );
            }
            4 => records.get_mut(&2).unwrap().record.language = "javascript".to_owned(),
            5 => {
                let wrong = records[&5].record.id;
                records.get_mut(&11).unwrap().direct_parent = ContainerRef::Entity(wrong);
            }
            6 => {
                records.get_mut(&2).unwrap().record.evidence.source = Some(SourceRef::new(
                    source().repository(),
                    GenerationId::from_bytes([9; 20]),
                    at(6, end_function()).span(),
                    source().content_hash(),
                    None,
                ))
            }
            7 => input.retain(|fact| fact.local_id() != 6),
            8 => {
                let index = input.iter().position(|fact| fact.local_id() == 14).unwrap();
                input[index] = fact(
                    14,
                    Some(5),
                    SyntaxFactKind::Signature,
                    6,
                    end_function(),
                    "jsonnet.lexical_context.signature",
                );
            }
            9 => {
                let index = input.iter().position(|fact| fact.local_id() == 3).unwrap();
                input[index] = fact(
                    3,
                    Some(5),
                    SyntaxFactKind::Scope,
                    6,
                    end_function(),
                    "javascript.function.scope",
                );
            }
            10 => {
                let index = input.iter().position(|fact| fact.local_id() == 3).unwrap();
                input[index] = fact(
                    3,
                    Some(5),
                    SyntaxFactKind::Signature,
                    6,
                    end_function(),
                    "jsonnet.function.scope",
                );
            }
            _ => {
                records.remove(&11);
            }
        }
        assert_eq!(
            resolve(&input, &records, 12, if case == 11 { 2 } else { 11 }),
            None,
            "case={case}"
        );
    }
}

#[test]
fn absent_local_definitions_never_fall_back_to_another_owner_or_spelling() {
    for case in 0..5 {
        let mut input = facts();
        let mut records = entities();
        match case {
            0 => records.get_mut(&8).unwrap().definition_local_id = None,
            1 => {
                let index = input.iter().position(|fact| fact.local_id() == 9).unwrap();
                input[index] = fact(
                    9,
                    Some(2),
                    SyntaxFactKind::Occurrence,
                    13,
                    18,
                    "jsonnet.name.definition",
                );
            }
            2 => input.push(fact(
                16,
                Some(8),
                SyntaxFactKind::Occurrence,
                13,
                18,
                "jsonnet.name.definition",
            )),
            3 => records.get_mut(&8).unwrap().record.canonical_name = "other".to_owned(),
            _ => {
                let source = source();
                records.get_mut(&8).unwrap().record.evidence.source = Some(SourceRef::new(
                    source.repository(),
                    source.generation(),
                    at(13, 18).span(),
                    content_hash(b"foreign"),
                    None,
                ));
            }
        }
        assert_eq!(resolve(&input, &records, 12, 11), None, "case={case}");
    }
}
