//! Native TypeScript Interface headers retain their own written source.
//! Capture and gap traces precede the desired header assertions so the failing
//! baseline records evidence without treating its missing capture as a cause.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, FactRef, LexicalEvidenceKind, NormalizedIrDocument};

const ORIGINAL: &[u8] = include_bytes!("../fixtures/typescript_signature_proof/options-test.ts");
const TRACE_FACTS: usize = 32;
const TRACE_DEPTH: usize = 32;

fn case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn frame(fixture: &Fixture, case: LanguageCase) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case, &budget);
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
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(
        output.document().files[0].content_hash,
        fixture.source.content_hash()
    );
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    (parsed, output)
}

fn span(fixture: &Fixture, start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(fixture.source.span().file(), start as u64, end as u64).unwrap()
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn text(source: &str, selected: SourceSpan) -> &str {
    &source[usize::try_from(selected.start_byte()).unwrap()
        ..usize::try_from(selected.end_byte()).unwrap()]
}

fn ancestors(parsed: &ParseOutput, fact: &SyntaxFact) -> Vec<u64> {
    let mut chain = Vec::new();
    let mut parent = fact.parent();
    while let Some(id) = parent {
        assert!(
            chain.len() < TRACE_DEPTH,
            "selected parent chain stays bounded"
        );
        assert!(!chain.contains(&id), "native parent chain is acyclic");
        chain.push(id);
        parent = parsed
            .facts()
            .iter()
            .find(|candidate| candidate.local_id() == id)
            .expect("native parent is retained")
            .parent();
    }
    chain
}

fn declaration(parsed: &ParseOutput, selected: SourceSpan) -> &SyntaxFact {
    let candidates = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.interface.declaration"
                && fact.span() == selected
        })
        .collect::<Vec<_>>();
    assert_eq!(
        candidates.len(),
        1,
        "one exact native Interface declaration"
    );
    candidates[0]
}

fn definition(
    document: &NormalizedIrDocument,
    selected: SourceSpan,
) -> &rootlight_ir::EntityRecord {
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == selected)
        .collect::<Vec<_>>();
    assert_eq!(
        sites.len(),
        1,
        "one exact written definition at {selected:?}"
    );
    assert_eq!(
        sites[0].source.content_hash(),
        document.files[0].content_hash
    );
    let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
        panic!("written definition resolves to its own source entity")
    };
    document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap()
}

fn assert_source(entity: &rootlight_ir::EntityRecord, fixture: &Fixture, selected: SourceSpan) {
    let source = entity
        .evidence
        .source
        .as_ref()
        .expect("retained entity has physical evidence");
    assert_eq!(source.span(), selected);
    assert_eq!(source.repository(), fixture.source.repository());
    assert_eq!(source.generation(), fixture.source.generation());
    assert_eq!(source.content_hash(), fixture.source.content_hash());
}

fn assert_contains(document: &NormalizedIrDocument, parent: SymbolId, child: SymbolId) {
    let edges = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(parent)
                && edge.object == RelationEndpoint::Entity(child)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1, "one authored containment edge");
    assert_eq!(
        edges[0].evidence.source.as_ref().unwrap().content_hash(),
        document.files[0].content_hash
    );
}

fn lexical_signatures(output: &AnalysisOutput, owner: SymbolId) -> Vec<(String, SourceRef)> {
    output
        .document()
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            if lexical.kind() != LexicalEvidenceKind::Signature
                || lexical.subject() != FactRef::Entity(owner)
            {
                return None;
            }
            assert!(
                !lexical.is_truncated(),
                "selected written header is complete"
            );
            assert_eq!(
                lexical.complete_text_hash(),
                content_hash(lexical.text().as_bytes())
            );
            Some((
                lexical.text().to_owned(),
                envelope.evidence.source.clone().unwrap(),
            ))
        })
        .collect()
}

fn trace_before_header_assertion(
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    source: &str,
    owner: &SyntaxFact,
    entity: &rootlight_ir::EntityRecord,
) {
    let relevant = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && (contains(owner.span(), fact.span()) || contains(fact.span(), owner.span()))
        })
        .collect::<Vec<_>>();
    let rows = relevant.iter().take(TRACE_FACTS).map(|fact| serde_json::json!({
        "local_id": fact.local_id(), "parent": fact.parent(), "kind": fact.syntax_kind().as_str(),
        "span": [fact.span().start_byte(), fact.span().end_byte()],
        "written_prefix": text(source, fact.span()).chars().take(128).collect::<String>(),
        "ancestor_ids": ancestors(parsed, fact),
    })).collect::<Vec<_>>();
    let gaps = output
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.detail == "signature-capture-unavailable" && gap.source.span() == owner.span()
        })
        .collect::<Vec<_>>();
    for gap in &gaps {
        assert_eq!(gap.domain, FactDomain::Extensions);
        assert_eq!(gap.reason, SkippedRegionReason::UnsupportedConstruct);
        assert_eq!(
            gap.source.content_hash(),
            output.document().files[0].content_hash
        );
        assert_eq!(
            gap.source.repository(),
            entity.evidence.source.as_ref().unwrap().repository()
        );
        assert_eq!(
            gap.source.generation(),
            entity.evidence.source.as_ref().unwrap().generation()
        );
    }
    let lexical = lexical_signatures(output, entity.id);
    // A repaired header removes this fallback. The baseline must still prove
    // its exact gap before failing the desired positive assertion below.
    if lexical.is_empty() {
        assert_eq!(
            gaps.len(),
            1,
            "missing lexical header retains one exact source gap"
        );
    }
    eprintln!(
        "INTERFACE_HEADER_PROOF {}",
        serde_json::json!({
            "declaration": {"id": owner.local_id(), "parent": owner.parent(),
                "span": [owner.span().start_byte(), owner.span().end_byte()],
                "ancestor_ids": ancestors(parsed, owner)},
            "entity": {"name": entity.canonical_name, "kind": format!("{:?}", entity.kind)},
            "relevant_signature_count": relevant.len(), "trace_limit": TRACE_FACTS,
            "trace_truncated": relevant.len() > TRACE_FACTS, "signatures": rows,
            "same_span_signature_gap_count": gaps.len(), "lexical_signature_count": lexical.len(),
        })
    );
}

fn assert_own_header(
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    source: &str,
    native: &SyntaxFact,
    entity: &rootlight_ir::EntityRecord,
    expected: &str,
    header: SourceSpan,
) {
    let signatures = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.span() == header
                && ancestors(parsed, fact).contains(&native.local_id())
                && !fact.syntax_kind().as_str().contains(".export_")
                && !fact.syntax_kind().as_str().contains(".default_export_")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        signatures.len(),
        1,
        "one native Interface-owned header, not a borrowed formal list"
    );
    assert_eq!(text(source, signatures[0].span()), expected);
    let lexical = lexical_signatures(output, entity.id);
    assert_eq!(
        lexical.len(),
        1,
        "one subject-bound complete Interface header"
    );
    assert_eq!(lexical[0].0, expected);
    assert_eq!(lexical[0].1.span(), header);
    let full_source = output.document().files[0].evidence.source.as_ref().unwrap();
    assert_eq!(lexical[0].1.repository(), full_source.repository());
    assert_eq!(lexical[0].1.generation(), full_source.generation());
    assert_eq!(lexical[0].1.content_hash(), full_source.content_hash());
    assert!(output.document().skipped_regions.iter().all(|gap| {
        gap.detail != "signature-capture-unavailable" || gap.source.span() != native.span()
    }));
}

#[test]
fn original_options_interface_keeps_its_own_header_and_written_field() {
    assert_eq!(ORIGINAL.len(), 10_750);
    let input = case("types/test/options-test.ts");
    let fixture = Fixture::new(input, ORIGINAL);
    let source = std::str::from_utf8(ORIGINAL).unwrap();
    let (parsed, output) = frame(&fixture, input);
    let full = span(&fixture, 6788, 6841);
    let name = span(&fixture, 6798, 6813);
    let native = declaration(&parsed, full);
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.type_identifier.definition"
                && fact.span() == name
                && ancestors(&parsed, fact).contains(&native.local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names.len(),
        1,
        "the native name belongs to this exact Interface"
    );
    let entity = definition(output.document(), name);
    assert_eq!(entity.kind, EntityKind::Interface);
    assert_eq!(entity.canonical_name, "ScopedSlotProps");
    assert_source(entity, &fixture, full);
    let field = definition(output.document(), span(&fixture, 6823, 6826));
    assert_eq!(field.kind, EntityKind::Field);
    assert_eq!(field.canonical_name, "msg");
    assert_source(field, &fixture, span(&fixture, 6823, 6834));
    assert_eq!(field.container, Some(ContainerRef::Entity(entity.id)));
    assert_contains(output.document(), entity.id, field.id);
    assert_eq!(source.as_bytes()[6814], b'{');
    trace_before_header_assertion(&parsed, &output, source, native, entity);
    assert_own_header(
        &parsed,
        &output,
        source,
        native,
        entity,
        "interface ScopedSlotProps",
        span(&fixture, 6788, 6813),
    );
}

#[test]
fn exported_generic_interface_keeps_own_header_across_dialects_and_body_edits() {
    const NAME: &str = "Exported";
    const PREFIX: &str = "export ";
    const HEADER: &str = "interface Exported<T extends { marker: string } = { marker: \"}\" }> extends Base<T>, NS.Other";
    const BODY: &str = " { callback: (inner: number) => string; method(value: number): void; }";
    for path in [
        "types/test/interface-headers.ts",
        "types/test/interface-headers.tsx",
    ] {
        let input = case(path);
        let source = format!("{PREFIX}{HEADER}{BODY}\n");
        let fixture = Fixture::new(input, source.as_bytes());
        let (parsed, output) = frame(&fixture, input);
        let full = span(&fixture, PREFIX.len(), source.len() - 1);
        let name_start = PREFIX.len() + HEADER.find(NAME).unwrap();
        let entity = definition(
            output.document(),
            span(&fixture, name_start, name_start + NAME.len()),
        );
        assert_eq!(entity.kind, EntityKind::Interface);
        assert_eq!(entity.canonical_name, NAME);
        assert_source(entity, &fixture, full);
        let native = declaration(&parsed, full);
        assert!(
            parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Signature
                    && fact.syntax_kind().as_str()
                        == "typescript.export_named_declaration.signature"
                    && fact.span() == full),
            "export metadata survives separately from the written Interface header"
        );
        for binder in ["inner", "value"] {
            let start = source.find(&format!("{binder}: number")).unwrap();
            assert_eq!(
                definition(
                    output.document(),
                    span(&fixture, start, start + binder.len())
                )
                .kind,
                EntityKind::Parameter
            );
        }
        trace_before_header_assertion(&parsed, &output, &source, native, entity);
        assert_own_header(
            &parsed,
            &output,
            &source,
            native,
            entity,
            HEADER,
            span(&fixture, PREFIX.len(), PREFIX.len() + HEADER.len()),
        );
        let changed = format!(
            "{PREFIX}{HEADER} {{ changed: number; callback: (inner: number) => string; }}\n"
        );
        let rewritten = fixture.rewrite(changed.as_bytes());
        let (after_parsed, after) = frame(&rewritten, input);
        let after_full = span(&rewritten, PREFIX.len(), changed.len() - 1);
        let after_entity = definition(
            after.document(),
            span(&rewritten, name_start, name_start + NAME.len()),
        );
        assert_eq!(
            after_entity.id, entity.id,
            "body-only edits preserve Interface identity"
        );
        assert_ne!(
            rewritten.source.content_hash(),
            fixture.source.content_hash()
        );
        assert_source(after_entity, &rewritten, after_full);
        let after_native = declaration(&after_parsed, after_full);
        trace_before_header_assertion(&after_parsed, &after, &changed, after_native, after_entity);
        assert_own_header(
            &after_parsed,
            &after,
            &changed,
            after_native,
            after_entity,
            HEADER,
            span(&rewritten, PREFIX.len(), PREFIX.len() + HEADER.len()),
        );
        assert!(
            !after
                .document()
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls)
        );
    }
}
