//! Source-owned Class and Enum header baselines use unchanged whole Vue inputs.
//! Native declaration/name and IR ownership checks precede the desired header
//! assertion so a missing capture is recorded without assuming its cause.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, FactRef, LexicalEvidenceKind};

const OPTIONS: &[u8] = include_bytes!("../fixtures/typescript_signature_proof/options-test.ts");
const OPERATIONS: &[u8] = include_bytes!("../fixtures/typescript_type_headers/operations.ts");
const TRACE_LIMIT: usize = 16;
const PARENT_LIMIT: usize = 32;

struct Witness {
    name: &'static str,
    kind: EntityKind,
    declaration: &'static str,
    definition: &'static str,
    full: (usize, usize),
    name_span: (usize, usize),
    header_span: (usize, usize),
    header: &'static str,
    exported: bool,
}

fn span(fixture: &Fixture, range: (usize, usize)) -> SourceSpan {
    SourceSpan::new(fixture.source.span().file(), range.0 as u64, range.1 as u64).unwrap()
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn parents(parsed: &ParseOutput, fact: &SyntaxFact) -> Vec<u64> {
    let mut chain = Vec::new();
    let mut next = fact.parent();
    while let Some(id) = next {
        assert!(chain.len() < PARENT_LIMIT, "bounded native ancestry");
        assert!(!chain.contains(&id), "acyclic native ancestry");
        chain.push(id);
        next = parsed
            .facts()
            .iter()
            .find(|fact| fact.local_id() == id)
            .expect("native parent remains retained")
            .parent();
    }
    chain
}

fn assert_witness(path: &'static str, bytes: &[u8], expected: Witness) {
    let case = LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    };
    let fixture = Fixture::new(case, bytes);
    let source = std::str::from_utf8(bytes).unwrap();
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let limits = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case, &limits);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, case),
        &input,
        &ExtensionSupport::default(),
    );
    let doc = output.document();
    validate_ir_document(doc, limits.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(fixture.source.content_hash(), content_hash(bytes));
    assert_eq!(doc.files[0].content_hash, fixture.source.content_hash());
    assert_eq!(doc.files[0].evidence.source.as_ref(), Some(&fixture.source));

    let full = span(&fixture, expected.full);
    let name = span(&fixture, expected.name_span);
    let header = span(&fixture, expected.header_span);
    assert_eq!(
        &bytes[expected.name_span.0..expected.name_span.1],
        expected.name.as_bytes()
    );
    assert_eq!(
        &bytes[expected.header_span.0..expected.header_span.1],
        expected.header.as_bytes()
    );
    assert_eq!(bytes[expected.header_span.1 + 1], b'{');
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == expected.declaration
                && fact.span() == full
        })
        .collect::<Vec<_>>();
    assert_eq!(declarations.len(), 1, "one exact native type declaration");
    let declaration = declarations[0];
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == expected.definition
                && fact.span() == name
                && parents(&parsed, fact).contains(&declaration.local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names.len(),
        1,
        "the native definition name belongs to this type"
    );
    let definitions = doc
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == name)
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1, "one exact written Definition");
    assert_eq!(
        definitions[0].source.repository(),
        fixture.source.repository()
    );
    assert_eq!(
        definitions[0].source.generation(),
        fixture.source.generation()
    );
    assert_eq!(
        definitions[0].source.content_hash(),
        fixture.source.content_hash()
    );
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("written Definition resolves to its own type")
    };
    let entity = doc
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, expected.kind);
    assert_eq!(entity.canonical_name, expected.name);
    let evidence = entity.evidence.source.as_ref().unwrap();
    assert_eq!(evidence.span(), full);
    assert_eq!(evidence.repository(), fixture.source.repository());
    assert_eq!(evidence.generation(), fixture.source.generation());
    assert_eq!(evidence.content_hash(), fixture.source.content_hash());
    let Some(ContainerRef::Entity(module_id)) = entity.container else {
        panic!("the written type belongs to its physical Module")
    };
    let module = doc
        .entities
        .iter()
        .find(|entity| entity.id == module_id)
        .unwrap();
    assert_eq!(module.kind, EntityKind::Module);
    assert_eq!(module.evidence.source.as_ref(), Some(&fixture.source));
    assert_eq!(definitions[0].enclosing, Some(module_id));
    let containment = doc
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(module_id)
                && edge.object == RelationEndpoint::Entity(entity.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        containment.len(),
        1,
        "one source-owned Module Contains type"
    );
    assert_eq!(containment[0].evidence.source.as_ref(), Some(evidence));
    if expected.exported {
        assert_eq!(&bytes[98..105], b"export ");
        assert!(
            parsed.facts().iter().any(|fact| {
                fact.kind() == SyntaxFactKind::Signature
                    && fact.span() == full
                    && fact.syntax_kind().as_str()
                        == "typescript.export_named_declaration.signature"
            }),
            "full-node export metadata is separate from the own header"
        );
    }

    let lexical = doc
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let value = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            (value.kind() == LexicalEvidenceKind::Signature
                && value.subject() == FactRef::Entity(entity.id))
            .then(|| {
                assert!(!value.is_truncated());
                assert_eq!(
                    value.complete_text_hash(),
                    content_hash(value.text().as_bytes())
                );
                (
                    value.text().to_owned(),
                    envelope.evidence.source.clone().unwrap(),
                )
            })
        })
        .collect::<Vec<_>>();
    let gaps = doc
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "signature-capture-unavailable" && gap.source.span() == full)
        .collect::<Vec<_>>();
    for gap in &gaps {
        assert_eq!(gap.domain, FactDomain::Extensions);
        assert_eq!(gap.reason, SkippedRegionReason::UnsupportedConstruct);
        assert_eq!(gap.source.repository(), fixture.source.repository());
        assert_eq!(gap.source.generation(), fixture.source.generation());
        assert_eq!(gap.source.content_hash(), fixture.source.content_hash());
    }
    if lexical.is_empty() {
        assert_eq!(gaps.len(), 1, "missing header retains an exact source gap");
    }
    let signatures = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && (contains(full, fact.span()) || contains(fact.span(), full))
        })
        .collect::<Vec<_>>();
    let trace = signatures
        .iter()
        .take(TRACE_LIMIT)
        .map(|fact| {
            let start = usize::try_from(fact.span().start_byte()).unwrap();
            let end = usize::try_from(fact.span().end_byte()).unwrap();
            serde_json::json!({
                "id": fact.local_id(), "parent": fact.parent(),
                "kind": fact.syntax_kind().as_str(), "span": [start, end],
                "ancestor_ids": parents(&parsed, fact),
                "written_prefix": source[start..end].chars().take(96).collect::<String>(),
            })
        })
        .collect::<Vec<_>>();
    eprintln!(
        "TYPE_HEADER_PROOF {}",
        serde_json::json!({
            "path": path, "name": expected.name,
            "declaration": {"id": declaration.local_id(), "parent": declaration.parent(),
                "span": expected.full, "ancestor_ids": parents(&parsed, declaration)},
            "native_definition": {"id": names[0].local_id(), "parent": names[0].parent(),
                "span": expected.name_span},
            "entity_kind": format!("{:?}", entity.kind), "module_contains": containment.len(),
            "relevant_signature_count": signatures.len(), "trace_limit": TRACE_LIMIT,
            "trace_truncated": signatures.len() > TRACE_LIMIT, "signatures": trace,
            "same_span_signature_gap_count": gaps.len(), "lexical_signature_count": lexical.len(),
        })
    );

    let own = signatures
        .iter()
        .filter(|fact| {
            fact.span() == header
                && parents(&parsed, fact).contains(&declaration.local_id())
                && !fact.syntax_kind().as_str().contains(".export_")
                && !fact.syntax_kind().as_str().contains(".default_export_")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        own.len(),
        1,
        "one native type-owned header, without body or export donation"
    );
    assert_eq!(lexical.len(), 1, "one complete subject-bound type header");
    assert_eq!(lexical[0].0, expected.header);
    assert_eq!(lexical[0].1.span(), header);
    assert_eq!(lexical[0].1.repository(), fixture.source.repository());
    assert_eq!(lexical[0].1.generation(), fixture.source.generation());
    assert_eq!(lexical[0].1.content_hash(), fixture.source.content_hash());
    assert!(
        gaps.is_empty(),
        "the retained own header removes its fallback gap"
    );
}

#[test]
fn original_options_class_keeps_its_own_written_header() {
    assert_eq!(OPTIONS.len(), 10_750);
    assert_witness(
        "types/test/options-test.ts",
        OPTIONS,
        Witness {
            name: "User",
            kind: EntityKind::Class,
            declaration: "typescript.class.declaration",
            definition: "typescript.type_identifier.definition",
            full: (1002, 1034),
            name_span: (1008, 1012),
            header_span: (1002, 1012),
            header: "class User",
            exported: false,
        },
    );
}

#[test]
fn original_operations_const_enum_keeps_its_header_separate_from_export_metadata() {
    assert_eq!(OPERATIONS.len(), 302);
    assert_witness(
        "src/v3/reactivity/operations.ts",
        OPERATIONS,
        Witness {
            name: "TrackOpTypes",
            kind: EntityKind::Enum,
            declaration: "typescript.enum.declaration",
            definition: "typescript.identifier.definition",
            full: (105, 168),
            name_span: (116, 128),
            header_span: (105, 128),
            header: "const enum TrackOpTypes",
            exported: true,
        },
    );
}
