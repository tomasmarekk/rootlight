//! Computed object methods retain authored ownership without evaluating keys.
//! Exact native witnesses distinguish callable bodies from their outer key
//! evaluation context, including bounded replay and physical Unicode sources.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse, testkit::MockParseProvider,
};
use rootlight_ir::{
    ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind, NormalizedIrDocument,
};

const DEFINITION: &str = "typescript.computed_source_method.definition";
// The four Vue iterator fixtures share this method; provenance and its MIT license
// are retained in tests/fixtures/typescript_computed_methods/.
const VUE_METHOD: &str = "[Symbol.iterator]() {\r\n          const iterator = {\r\n            index: 0,\r\n            models: this.models,\r\n            next() {\r\n              if (this.index < this.models.length) {\r\n                return { value: this.models[this.index++] }\r\n              } else {\r\n                return { done: true }\r\n              }\r\n            }\r\n          }\r\n          return iterator\r\n        }";

fn case() -> LanguageCase {
    LanguageCase {
        path: "test/unit/features/directives/computed-methods.spec.ts",
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn input<'a>(
    fixture: &'a Fixture,
    encoding: &str,
    budget: &'a AnalysisLimits,
) -> AnalysisRequest<'a> {
    AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(case()),
        EncodingId::new(encoding).unwrap(),
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        budget,
    )
    .unwrap()
    .with_generated_status(false)
}

fn frame(bytes: &[u8], encoding: &str) -> (Fixture, ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let fixture = Fixture::new(case(), bytes);
    let budget = limits();
    let request = input(&fixture, encoding, &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, case()),
        &request,
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(fixture.snapshot.content(), bytes);
    assert_eq!(output.document().files[0].content_hash, content_hash(bytes));
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    (fixture, parsed, output)
}

fn span(
    fixture: &Fixture,
    text: &str,
    start: usize,
    end: usize,
    encoding: &str,
    bom: usize,
) -> SourceSpan {
    let physical = |offset: usize| {
        u64::try_from(if encoding.starts_with("utf-16") {
            bom + text[..offset].encode_utf16().count() * 2
        } else {
            bom + offset
        })
        .unwrap()
    };
    SourceSpan::new(fixture.source.span().file(), physical(start), physical(end)).unwrap()
}

fn definition(document: &NormalizedIrDocument, at: SourceSpan) -> &EntityRecord {
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == at)
        .collect::<Vec<_>>();
    assert_eq!(
        definitions.len(),
        1,
        "one exact authored Definition at {at:?}"
    );
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("own Definition resolves to its entity")
    };
    document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap()
}

fn contains(document: &NormalizedIrDocument, parent: SymbolId, child: SymbolId) {
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(parent)
                && edge.object == RelationEndpoint::Entity(child))
            .count(),
        1
    );
    assert_eq!(
        document
            .entities
            .iter()
            .find(|entity| entity.id == child)
            .unwrap()
            .container,
        Some(ContainerRef::Entity(parent))
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "independent physical NAME, FULL and formal witnesses define this assertion"
)]
fn assert_method<'a>(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &'a AnalysisOutput,
    full: SourceSpan,
    name: SourceSpan,
    displayed: &str,
    signature: SourceSpan,
    formal_text: &str,
) -> &'a EntityRecord {
    let document = output.document();
    let method = definition(document, name);
    assert_eq!(method.kind, EntityKind::Method);
    assert_eq!(method.canonical_name, "<computed-method>");
    assert_eq!(method.display_name, displayed);
    assert_eq!(method.flags, [EntityFlag::Test, EntityFlag::Synthetic]);
    assert_eq!(method.evidence.source.as_ref().unwrap().span(), full);
    assert_eq!(
        method.evidence.source.as_ref().unwrap().content_hash(),
        fixture.source.content_hash()
    );
    let own = document
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Definition && site.source.span() == name)
        .unwrap();
    assert_eq!(own.syntax_kind, DEFINITION);
    assert_eq!(own.evidence.source.as_ref().unwrap().span(), full);
    assert!(
        parsed
            .facts()
            .iter()
            .any(|fact| fact.kind() == SyntaxFactKind::Declaration && fact.span() == full)
    );
    assert!(
        parsed
            .facts()
            .iter()
            .any(|fact| fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == DEFINITION
                && fact.span() == name)
    );
    let signatures = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            (lexical.kind() == LexicalEvidenceKind::Signature
                && lexical.subject() == FactRef::Entity(method.id))
            .then(|| {
                (
                    lexical.text().to_owned(),
                    envelope.evidence.source.as_ref().unwrap().span(),
                )
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(signatures, [(formal_text.to_owned(), signature)]);
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.source.span() == full
                && matches!(
                    gap.detail.as_str(),
                    "declaration-name-unavailable" | "stable-scope-identity-unavailable"
                ))
    );
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.role != OccurrenceRole::Definition
                && match &site.target {
                    OccurrenceTarget::Resolved { symbol } => *symbol == method.id,
                    OccurrenceTarget::Candidates { symbols, .. } => symbols.contains(&method.id),
                    OccurrenceTarget::Unresolved { .. } => false,
                }),
        "an authored computed method is not an evaluated name binding"
    );
    method
}

fn computed_ids(text: &str) -> Vec<SymbolId> {
    let (_, _, output) = frame(text.as_bytes(), "utf-8");
    let mut methods = output
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Method && entity.canonical_name == "<computed-method>"
        })
        .collect::<Vec<_>>();
    methods.sort_by_key(|method| method.evidence.source.as_ref().unwrap().span().start_byte());
    methods.into_iter().map(|method| method.id).collect()
}

#[test]
fn four_original_iterator_excerpts_keep_nested_callable_owners() {
    let text = (0..4).map(|index| format!("function example{index}() {{\r\n  const iterable = {{ models: ['a', 'b', 'c'], index: 0,\r\n        {VUE_METHOD}\r\n  }}\r\n  return iterable\r\n}}\r\n")).collect::<String>();
    let (fixture, parsed, output) = frame(text.as_bytes(), "utf-8");
    let document = output.document();
    let mut ids = BTreeSet::new();
    for (offset, _) in text.match_indices(VUE_METHOD) {
        let physical = |start, end| span(&fixture, &text, start, end, "utf-8", 0);
        let method = assert_method(
            &fixture,
            &parsed,
            &output,
            physical(offset, offset + VUE_METHOD.len()),
            physical(offset, offset + "[Symbol.iterator]".len()),
            "[Symbol.iterator]",
            physical(
                offset + "[Symbol.iterator]".len(),
                offset + "[Symbol.iterator]()".len(),
            ),
            "()",
        );
        assert!(ids.insert(method.id));
        let iterable_start = text[..offset].rfind("const iterable").unwrap() + "const ".len();
        let iterable = definition(
            document,
            physical(iterable_start, iterable_start + "iterable".len()),
        );
        contains(document, iterable.id, method.id);
        let iterator_start = offset + VUE_METHOD.find("const iterator").unwrap() + "const ".len();
        let iterator = definition(
            document,
            physical(iterator_start, iterator_start + "iterator".len()),
        );
        assert_eq!(iterator.kind, EntityKind::Variable);
        contains(document, method.id, iterator.id);
        let next_start = offset + VUE_METHOD.find("next()").unwrap();
        let next = definition(document, physical(next_start, next_start + "next".len()));
        assert_eq!(next.kind, EntityKind::Method);
        assert_eq!(next.canonical_name, "next");
        contains(document, iterator.id, next.id);
    }
    assert_eq!(ids.len(), 4);
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "next")
            .count(),
        4
    );
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
}

#[test]
fn equal_computed_expressions_and_formals_keep_distinct_object_slots() {
    let text = "const first = { [key](value: number) { return value }, [key](value: number) { return value } };\nconst second = { [key](value: number) { return value } };\n";
    let ids = computed_ids(text);
    assert_eq!(ids.len(), 3);
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), 3);
    let (fixture, parsed, output) = frame(text.as_bytes(), "utf-8");
    for (offset, _) in text.match_indices("[key](value: number) { return value }") {
        let method = assert_method(
            &fixture,
            &parsed,
            &output,
            span(
                &fixture,
                text,
                offset,
                offset + "[key](value: number) { return value }".len(),
                "utf-8",
                0,
            ),
            span(&fixture, text, offset, offset + "[key]".len(), "utf-8", 0),
            "[key]",
            span(
                &fixture,
                text,
                offset + "[key]".len(),
                offset + "[key](value: number)".len(),
                "utf-8",
                0,
            ),
            "(value: number)",
        );
        let parameter_start = offset + "[key](".len();
        let parameter = definition(
            output.document(),
            span(
                &fixture,
                text,
                parameter_start,
                parameter_start + "value".len(),
                "utf-8",
                0,
            ),
        );
        assert_eq!(parameter.kind, EntityKind::Parameter);
        contains(output.document(), method.id, parameter.id);
    }
}

#[test]
fn prefix_and_body_comments_do_not_change_computed_method_identity() {
    let before = "const first = { [key](value: number) { return value }, [key](value: number) { return value } };\nconst second = { [key](value: number) { return value } };\n";
    let after = format!(
        "// unrelated λ😀 prefix\n{}",
        before.replacen("return value", "/* body-only comment */ return value", 1)
    );
    let original = computed_ids(before);
    assert_eq!(original.len(), 3);
    assert_eq!(computed_ids(&after), original);
}

#[test]
fn unicode_bom_and_utf16_preserve_exact_computed_name_full_and_signature_sources() {
    let text =
        "// λ😀\r\nconst iterable = { [Symbol.iterator](value: number) { return value } };\r\n";
    let full = "[Symbol.iterator](value: number) { return value }";
    let start = text.find(full).unwrap();
    for (encoding, bom, bytes) in [
        (
            "utf-8",
            3,
            [b"\xef\xbb\xbf".as_slice(), text.as_bytes()].concat(),
        ),
        (
            "utf-16le",
            2,
            [
                vec![0xff, 0xfe],
                text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            ]
            .concat(),
        ),
        (
            "utf-16be",
            2,
            [
                vec![0xfe, 0xff],
                text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            ]
            .concat(),
        ),
    ] {
        let (fixture, parsed, output) = frame(&bytes, encoding);
        let physical = |left, right| span(&fixture, text, left, right, encoding, bom);
        let method = assert_method(
            &fixture,
            &parsed,
            &output,
            physical(start, start + full.len()),
            physical(start, start + "[Symbol.iterator]".len()),
            "[Symbol.iterator]",
            physical(
                start + "[Symbol.iterator]".len(),
                start + "[Symbol.iterator](value: number)".len(),
            ),
            "(value: number)",
        );
        let name = output
            .document()
            .occurrences
            .iter()
            .find(|site| site.syntax_kind == DEFINITION)
            .unwrap();
        assert_eq!(name.source.content_hash(), content_hash(&bytes));
        let expected = if encoding == "utf-8" {
            "[Symbol.iterator]".as_bytes().to_vec()
        } else if encoding == "utf-16le" {
            "[Symbol.iterator]"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect()
        } else {
            "[Symbol.iterator]"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect()
        };
        assert_eq!(
            &bytes[usize::try_from(name.source.span().start_byte()).unwrap()
                ..usize::try_from(name.source.span().end_byte()).unwrap()],
            expected
        );
        assert_eq!(
            method.evidence.source.as_ref().unwrap().generation(),
            fixture.source.generation()
        );
    }
}

#[test]
fn shadowed_symbol_key_evaluation_stays_outside_the_method_body_scope() {
    let text = "const Symbol = { iterator: 'outer' };\nconst iterable = { [Symbol.iterator](Symbol: number) { return Symbol } };\n";
    let (fixture, parsed, output) = frame(text.as_bytes(), "utf-8");
    let start = text.find("[Symbol.iterator]").unwrap();
    let full = "[Symbol.iterator](Symbol: number) { return Symbol }";
    let method = assert_method(
        &fixture,
        &parsed,
        &output,
        span(&fixture, text, start, start + full.len(), "utf-8", 0),
        span(
            &fixture,
            text,
            start,
            start + "[Symbol.iterator]".len(),
            "utf-8",
            0,
        ),
        "[Symbol.iterator]",
        span(
            &fixture,
            text,
            start + "[Symbol.iterator]".len(),
            start + "[Symbol.iterator](Symbol: number)".len(),
            "utf-8",
            0,
        ),
        "(Symbol: number)",
    );
    let key_span = span(
        &fixture,
        text,
        start + 1,
        start + 1 + "Symbol".len(),
        "utf-8",
        0,
    );
    let body_start = text.find("return Symbol").unwrap() + "return ".len();
    let body_span = span(
        &fixture,
        text,
        body_start,
        body_start + "Symbol".len(),
        "utf-8",
        0,
    );
    let key = output
        .document()
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Reference && site.source.span() == key_span)
        .unwrap();
    let body = output
        .document()
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Reference && site.source.span() == body_span)
        .unwrap();
    assert_ne!(key.enclosing, Some(method.id));
    assert_eq!(body.enclosing, Some(method.id));
    let member_start = start + "[Symbol.".len();
    let member_span = span(
        &fixture,
        text,
        member_start,
        member_start + "iterator".len(),
        "utf-8",
        0,
    );
    let member_reads = output
        .document()
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Read && site.source.span() == member_span)
        .collect::<Vec<_>>();
    let [member_read] = member_reads.as_slice() else {
        panic!("expected one written member read, got {member_reads:?}");
    };
    let written_key = span(
        &fixture,
        text,
        start,
        start + "[Symbol.iterator]".len(),
        "utf-8",
        0,
    );
    assert_eq!(
        member_read.evidence.source.as_ref().unwrap().span(),
        written_key
    );
    assert_eq!(member_read.enclosing, key.enclosing);
    let parameter_start = start + "[Symbol.iterator](".len();
    let parameter = definition(
        output.document(),
        span(
            &fixture,
            text,
            parameter_start,
            parameter_start + "Symbol".len(),
            "utf-8",
            0,
        ),
    );
    contains(output.document(), method.id, parameter.id);
}

#[test]
fn arbitrary_key_calls_keep_written_declaration_without_dispatch_to_it() {
    let text = "const iterable = { [makeKey()](value) { return value } };\n";
    let (fixture, parsed, output) = frame(text.as_bytes(), "utf-8");
    let start = text.find("[makeKey()]").unwrap();
    let method = assert_method(
        &fixture,
        &parsed,
        &output,
        span(
            &fixture,
            text,
            start,
            start + "[makeKey()](value) { return value }".len(),
            "utf-8",
            0,
        ),
        span(
            &fixture,
            text,
            start,
            start + "[makeKey()]".len(),
            "utf-8",
            0,
        ),
        "[makeKey()]",
        span(
            &fixture,
            text,
            start + "[makeKey()]".len(),
            start + "[makeKey()](value)".len(),
            "utf-8",
            0,
        ),
        "(value)",
    );
    let key_call_span = span(
        &fixture,
        text,
        start + 1,
        start + 1 + "makeKey".len(),
        "utf-8",
        0,
    );
    let key_calls = output
        .document()
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite && site.source.span() == key_call_span)
        .collect::<Vec<_>>();
    assert_eq!(key_calls.len(), 1);
    assert_ne!(key_calls[0].enclosing, Some(method.id));
    assert!(
        !output
            .document()
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls
                && (edge.object == RelationEndpoint::Entity(method.id)
                    || edge.subject == RelationEndpoint::Entity(method.id)))
    );
}

#[test]
fn required_fact_floor_and_replay_preserve_computed_method_slots() {
    let text = "consume({}); const iterable = { [key](value) { return value }, [key](value) { return value } };\n";
    let native = Arc::new(provider());
    let frontend = analyzer(&native, case());
    let fixture = Fixture::new(case(), text.as_bytes());
    let wide = limits();
    let full_request = input(&fixture, "utf-8", &wide);
    let required = native
        .required_syntax_fact_count(&full_request.to_parse_request(), &deadline())
        .unwrap();
    let full = analyze(&frontend, &full_request, &ExtensionSupport::default());
    let expected = full
        .document()
        .entities
        .iter()
        .filter(|entity| entity.canonical_name == "<computed-method>")
        .map(|entity| entity.id)
        .collect::<BTreeSet<_>>();
    assert_eq!(expected.len(), 2);
    let exact = limits_with_syntax_records(required);
    let exact_request = input(&fixture, "utf-8", &exact);
    let (bounded, artifact) = frontend
        .analyze_and_capture(
            &exact_request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(artifact.syntax_fact_count(), required);
    assert_eq!(
        bounded
            .document()
            .entities
            .iter()
            .filter(|entity| entity.canonical_name == "<computed-method>")
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>(),
        expected
    );
    let replay = frontend
        .analyze_from_artifact(
            &exact_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(replay.document(), bounded.document());
    let short = limits_with_syntax_records(required - 1);
    assert!(
        matches!(frontend.prepare_artifact(&input(&fixture, "utf-8", &short), &deadline()),
        Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit }))
        if observed == required && limit == required - 1)
    );
}

#[test]
fn missing_or_ambiguous_native_metadata_refuses_method_and_child_owner_donation() {
    let text = "const iterable = { [key](value) { const iterator = { next() { return value } }; return iterator } };\n";
    let (fixture, parsed, _) = frame(text.as_bytes(), "utf-8");
    let evaluation = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == "typescript.computed_method_evaluation.signature"
        })
        .unwrap();
    let body = parsed
        .facts()
        .iter()
        .find(|fact| fact.syntax_kind().as_str() == "typescript.computed_method_body.signature")
        .unwrap();
    for fault in [
        "missing-evaluation",
        "wrong-evaluation-kind",
        "duplicate-body",
    ] {
        let mut facts = parsed.facts().to_vec();
        match fault {
            "missing-evaluation" => facts.retain(|fact| fact.local_id() != evaluation.local_id()),
            "wrong-evaluation-kind" => {
                let replacement = SyntaxFact::new(
                    evaluation.local_id(),
                    evaluation.parent(),
                    SyntaxFactKind::Comment,
                    evaluation.span(),
                    evaluation.depth(),
                    evaluation.syntax_kind().clone(),
                );
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == evaluation.local_id())
                    .unwrap() = replacement;
            }
            "duplicate-body" => {
                let next = facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1;
                facts.push(SyntaxFact::new(
                    next,
                    body.parent(),
                    body.kind(),
                    body.span(),
                    body.depth(),
                    body.syntax_kind().clone(),
                ));
            }
            _ => unreachable!(),
        }
        let native = provider();
        let replay = MockParseProvider::new(
            native.capabilities().clone(),
            facts,
            parsed.diagnostics().to_vec(),
            parsed.report().coverage().clone(),
        )
        .with_syntax_nodes(parsed.report().resources().syntax_nodes() + 1);
        let frontend = TreeSitterAnalyzer::new(
            Arc::new(replay),
            producer_identity(),
            language(case()),
            case().frontend,
            content_hash(BINARY_SEED),
        )
        .unwrap();
        let budget = limits();
        let output = analyze(
            &frontend,
            &input(&fixture, "utf-8", &budget),
            &ExtensionSupport::default(),
        );
        validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|entity| entity.canonical_name == "<computed-method>"),
            "{fault}"
        );
        assert!(
            !output.document().entities.iter().any(|entity| matches!(
                entity.canonical_name.as_str(),
                "value" | "iterator" | "next"
            )),
            "{fault}: a refused callable cannot donate body entities to its outer owner"
        );
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities)
        );
    }
    let (_, _, incomplete) = frame(b"const iterable = { [key](value) { return", "utf-8");
    assert!(
        !incomplete
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "<computed-method>")
    );
}
