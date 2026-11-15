//! Shorthand members retain source structure and their independent value reads.
//! Native companions cannot donate ownership, erase reads, or renumber pairs.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse, testkit::MockParseProvider,
};
use rootlight_ir::{ContainerRef, EntityRecord, NormalizedIrDocument};

const DECLARATION: &str = "typescript.source_object_shorthand_field.declaration";
const DEFINITION: &str = "typescript.source_object_shorthand_field.definition";
const SOURCE: &str = "const value = 1, peer = 2;\nconst object = { plain: 0, value, value, nested: { peer }, run(value) { return { value }; } };\n";

fn case() -> LanguageCase {
    LanguageCase {
        path: "src/shorthand.ts",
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
    (fixture, parsed, output)
}

fn replay(fixture: &Fixture, parsed: &ParseOutput, facts: Vec<SyntaxFact>) -> AnalysisOutput {
    let native = provider();
    let mock = MockParseProvider::new(
        native.capabilities().clone(),
        facts,
        parsed.diagnostics().to_vec(),
        parsed.report().coverage().clone(),
    )
    .with_syntax_nodes(parsed.report().resources().syntax_nodes() + 1);
    let frontend = TreeSitterAnalyzer::new(
        Arc::new(mock),
        producer_identity(),
        language(case()),
        case().frontend,
        content_hash(BINARY_SEED),
    )
    .unwrap();
    let budget = limits();
    let output = analyze(
        &frontend,
        &input(fixture, "utf-8", &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    output
}

fn field(document: &NormalizedIrDocument, full: SourceSpan) -> &EntityRecord {
    let fields = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Field
                && entity.evidence.source.as_ref().map(SourceRef::span) == Some(full)
        })
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), 1);
    let field = fields[0];
    let Some(ContainerRef::Entity(owner)) = field.container else {
        panic!("shorthand owns its source object")
    };
    let shape = document
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(shape.kind, EntityKind::Struct);
    assert_eq!(shape.canonical_name, "<object-literal>");
    assert_eq!(shape.flags, [EntityFlag::Synthetic]);
    assert_eq!(shape.container, Some(ContainerRef::File(full.file())));
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: field.id })
        })
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0].syntax_kind, DEFINITION);
    assert_eq!(definitions[0].source.span(), full);
    assert_eq!(definitions[0].enclosing, Some(owner));
    assert_eq!(definitions[0].evidence.source, field.evidence.source);
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(owner)
                && edge.object == RelationEndpoint::Entity(field.id)
                && edge.evidence.source == field.evidence.source)
            .count(),
        1
    );
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Entities && gap.source.span() == full)
    );
    field
}

fn read(document: &NormalizedIrDocument, span: SourceSpan) -> &rootlight_ir::OccurrenceRecord {
    let reads = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference && site.source.span() == span)
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 1, "one independent value read at {span:?}");
    reads[0]
}

#[test]
fn mixed_duplicate_nested_and_shadowed_shorthand_keeps_original_value_ownership() {
    let (fixture, parsed, output) = frame(SOURCE.as_bytes(), "utf-8");
    let previous = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| !matches!(fact.syntax_kind().as_str(), DECLARATION | DEFINITION))
            .cloned()
            .collect(),
    );
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == DEFINITION)
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 4);
    let mut ids = BTreeSet::new();
    for name in names {
        let member = field(output.document(), name.span());
        assert!(ids.insert(member.id));
        let current = read(output.document(), name.span());
        let old = read(previous.document(), name.span());
        assert_eq!(current.source, old.source);
        assert_eq!(current.syntax_kind, old.syntax_kind);
        assert_eq!(current.enclosing, old.enclosing);
        assert_eq!(current.target, old.target);
        assert_ne!(
            current.target,
            OccurrenceTarget::Resolved { symbol: member.id }
        );
        assert_ne!(
            current.enclosing,
            member.container.and_then(|owner| match owner {
                ContainerRef::Entity(id) => Some(id),
                ContainerRef::File(_) | ContainerRef::Repository(_) => None,
            })
        );
    }
    let method = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "run")
        .unwrap();
    let start = SOURCE.rfind("value").unwrap();
    let last = SourceSpan::new(
        fixture.source.span().file(),
        start as u64,
        (start + 5) as u64,
    )
    .unwrap();
    assert_eq!(read(output.document(), last).enclosing, Some(method.id));
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field)
            .count(),
        6
    );

    let before = "const added = 1; consume({ plain: 0, run(value) { return value } });";
    let after = "const added = 1; consume({ added, plain: 0, run(value) { return value } });";
    let (_, _, old) = frame(before.as_bytes(), "utf-8");
    let (_, _, new) = frame(after.as_bytes(), "utf-8");
    for (kind, name) in [
        (EntityKind::Field, "plain"),
        (EntityKind::Method, "run"),
        (EntityKind::Parameter, "value"),
    ] {
        let select = |document: &NormalizedIrDocument| {
            document
                .entities
                .iter()
                .find(|entity| entity.kind == kind && entity.canonical_name == name)
                .map(|entity| (entity.id, entity.container))
                .unwrap()
        };
        assert_eq!(
            select(old.document()),
            select(new.document()),
            "{name} keeps its existing identity stream"
        );
    }
}

#[test]
fn missing_and_misparented_companions_refuse_only_their_shorthand_field() {
    let text = "const right = 1, left = 2; consume({ right }); consume({ left });";
    let (fixture, parsed, baseline) = frame(text.as_bytes(), "utf-8");
    let start = text.rfind("left").unwrap();
    let full = SourceSpan::new(
        fixture.source.span().file(),
        start as u64,
        (start + 4) as u64,
    )
    .unwrap();
    let name = parsed
        .facts()
        .iter()
        .find(|fact| fact.syntax_kind().as_str() == DEFINITION && fact.span() == full)
        .unwrap();
    let declaration = parsed
        .facts()
        .iter()
        .find(|fact| Some(fact.local_id()) == name.parent())
        .unwrap();
    let shape = parsed
        .facts()
        .iter()
        .find(|fact| Some(fact.local_id()) == declaration.parent())
        .unwrap();
    let scope = parsed
        .facts()
        .iter()
        .find(|fact| Some(fact.local_id()) == shape.parent())
        .unwrap();
    for misparent in [false, true] {
        let mut facts = parsed.facts().to_vec();
        if misparent {
            *facts
                .iter_mut()
                .find(|fact| fact.local_id() == name.local_id())
                .unwrap() = SyntaxFact::new(
                name.local_id(),
                Some(scope.local_id()),
                SyntaxFactKind::Occurrence,
                name.span(),
                scope.depth() + 1,
                name.syntax_kind().clone(),
            );
        } else {
            facts.retain(|fact| fact.local_id() != name.local_id());
        }
        let output = replay(&fixture, &parsed, facts);
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "left")
        );
        assert_eq!(
            output
                .document()
                .entities
                .iter()
                .filter(
                    |entity| entity.kind == EntityKind::Field && entity.canonical_name == "right"
                )
                .count(),
            1
        );
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.detail == "typescript-object-member-structure-unavailable"
                    && gap.source.span() == full)
        );
        assert_eq!(
            read(output.document(), full).target,
            read(baseline.document(), full).target
        );
        assert_eq!(
            read(output.document(), full).enclosing,
            read(baseline.document(), full).enclosing
        );
    }
}

#[test]
fn escaped_shorthand_and_assignment_patterns_do_not_fabricate_fields_or_erase_references() {
    let text = "const value = 1; const object = { \\u0076alue }; let promise, cb; ({ promise, cb } = incoming);";
    let (fixture, parsed, output) = frame(text.as_bytes(), "utf-8");
    let previous = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| !matches!(fact.syntax_kind().as_str(), DECLARATION | DEFINITION))
            .cloned()
            .collect(),
    );
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field)
    );
    for token in ["\\u0076alue", "promise, cb", "cb } ="] {
        let start = text.rfind(token).unwrap();
        let length = if token == "promise, cb" {
            7
        } else if token == "cb } =" {
            2
        } else {
            token.len()
        };
        let full = SourceSpan::new(
            fixture.source.span().file(),
            start as u64,
            (start + length) as u64,
        )
        .unwrap();
        let current = read(output.document(), full);
        let old = read(previous.document(), full);
        assert_eq!(current.target, old.target);
        assert_eq!(current.enclosing, old.enclosing);
    }
}

#[test]
fn utf16_same_span_read_and_definition_have_physical_ranges_and_required_structure() {
    let text = "// λ😀\r\nconst value = 1; const object = { value };\r\n";
    let bytes = std::iter::once(0xfeff)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let (fixture, _, wide) = frame(&bytes, "utf-16le");
    let start = text.rfind("value").unwrap();
    let physical = |offset| u64::try_from(2 + text[..offset].encode_utf16().count() * 2).unwrap();
    let full = SourceSpan::new(
        fixture.source.span().file(),
        physical(start),
        physical(start + 5),
    )
    .unwrap();
    field(wide.document(), full);
    assert_eq!(
        read(wide.document(), full).source.content_hash(),
        content_hash(&bytes)
    );
    let native = Arc::new(provider());
    let frontend = analyzer(&native, case());
    let wide_budget = limits();
    let required = native
        .required_syntax_fact_count(
            &input(&fixture, "utf-16le", &wide_budget).to_parse_request(),
            &deadline(),
        )
        .unwrap();
    let exact = limits_with_syntax_records(required);
    let request = input(&fixture, "utf-16le", &exact);
    let (output, artifact) = frontend
        .analyze_and_capture(
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    field(output.document(), full);
    assert_eq!(artifact.syntax_fact_count(), required);
    assert_eq!(
        output.document(),
        frontend
            .analyze_from_artifact(
                &request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline()
            )
            .unwrap()
            .document()
    );
    let short = limits_with_syntax_records(required - 1);
    assert!(
        matches!(frontend.prepare_artifact(&input(&fixture, "utf-16le", &short), &deadline()), Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit })) if observed == required && limit == required - 1)
    );
}
