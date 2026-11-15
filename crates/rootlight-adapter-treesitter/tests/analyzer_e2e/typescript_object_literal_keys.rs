//! Literal-key certificates refine computed structure without evaluating expressions.
//! A refused optional literal proof must retain the original computed Field and gap.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, execute_parse, testkit::MockParseProvider};
use rootlight_ir::{ContainerRef, EntityRecord, NormalizedIrDocument};

const NAME: &str = "typescript.source_object_computed_literal_field.definition";
const LITERAL: &str = "typescript.source_object_computed_literal.signature";
const GAP: &str = "typescript-computed-key-identity-unavailable";
const SOURCE: &str = "const value=1, key='x'; const object={ ['plain']: value, ['--theme-color' as any]: value, [((('nested' as string)))]: value, ['a\\u002db']: value, ['plain']: value, ['<computed-property>']: value, [key]: value };";

fn case() -> LanguageCase {
    LanguageCase {
        path: "src/literal-keys.ts",
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn input<'a>(fixture: &'a Fixture, budget: &'a AnalysisLimits) -> AnalysisRequest<'a> {
    AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(case()),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        budget,
    )
    .unwrap()
    .with_generated_status(false)
}

fn frame(text: &str) -> (Fixture, ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let fixture = Fixture::new(case(), text.as_bytes());
    let budget = limits();
    let request = input(&fixture, &budget);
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
        &input(fixture, &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    output
}

fn member(document: &NormalizedIrDocument, full: SourceSpan) -> &EntityRecord {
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
        panic!("literal key has its source object")
    };
    let shape = document
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(shape.kind, EntityKind::Struct);
    assert_eq!(shape.canonical_name, "<object-literal>");
    assert_eq!(shape.container, Some(ContainerRef::File(full.file())));
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == OccurrenceTarget::Resolved { symbol: field.id }
        })
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0].syntax_kind, NAME);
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

fn expression_sites(
    document: &NormalizedIrDocument,
) -> Vec<(
    SourceSpan,
    OccurrenceRole,
    String,
    Option<SymbolId>,
    OccurrenceTarget,
)> {
    let mut sites = document
        .occurrences
        .iter()
        .filter(|site| {
            matches!(
                site.role,
                OccurrenceRole::Reference | OccurrenceRole::CallSite | OccurrenceRole::TypeUse
            )
        })
        .map(|site| {
            (
                site.source.span(),
                site.role,
                site.syntax_kind.clone(),
                site.enclosing,
                site.target.clone(),
            )
        })
        .collect::<Vec<_>>();
    sites.sort_by(|left, right| (&left.0, &left.1, &left.2).cmp(&(&right.0, &right.1, &right.2)));
    sites
}

fn key_gaps(document: &NormalizedIrDocument, full: SourceSpan) -> usize {
    document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.domain == FactDomain::Relations && gap.detail == GAP && gap.source.span() == full
        })
        .count()
}

#[test]
fn clean_wrappers_escaped_and_duplicate_literal_keys_refine_only_their_computed_identity() {
    let (fixture, parsed, output) = frame(SOURCE);
    let fallback = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() != LITERAL)
            .cloned()
            .collect(),
    );
    assert_eq!(
        expression_sites(output.document()),
        expression_sites(fallback.document())
    );
    let mut identities = BTreeSet::new();
    for (raw, canonical) in [
        ("['plain']", "plain"),
        ("['--theme-color' as any]", "--theme-color"),
        ("[((('nested' as string)))]", "nested"),
        ("['a\\u002db']", "a-b"),
        ("['<computed-property>']", "<computed-property>"),
    ] {
        for (start, _) in SOURCE.match_indices(raw) {
            let name = SourceSpan::new(
                fixture.source.span().file(),
                u64::try_from(start).unwrap(),
                u64::try_from(start + raw.len()).unwrap(),
            )
            .unwrap();
            let full = SourceSpan::new(
                name.file(),
                name.start_byte(),
                u64::try_from(start + raw.len() + ": value".len()).unwrap(),
            )
            .unwrap();
            let known = member(output.document(), full);
            assert_eq!(known.canonical_name, canonical);
            assert_eq!(known.display_name, raw);
            assert!(known.flags.is_empty());
            assert!(identities.insert(known.id));
            assert_eq!(key_gaps(output.document(), full), 0);
            let old = member(fallback.document(), full);
            assert_eq!(old.canonical_name, "<computed-property>");
            assert_eq!(old.flags, [EntityFlag::Synthetic]);
            assert_eq!(old.display_name, raw);
            assert_eq!(key_gaps(fallback.document(), full), 1);
            let definition = output
                .document()
                .occurrences
                .iter()
                .find(|site| {
                    site.target == OccurrenceTarget::Resolved { symbol: known.id }
                        && site.role == OccurrenceRole::Definition
                })
                .unwrap();
            assert_eq!(definition.source.span(), name);
        }
    }
    assert_eq!(identities.len(), 6);
    let dynamic = |document: &NormalizedIrDocument| {
        document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.display_name == "[key]")
            .unwrap()
            .id
    };
    assert_eq!(dynamic(output.document()), dynamic(fallback.document()));
    let native = Arc::new(provider());
    let wide = limits();
    let required = native
        .required_syntax_fact_count(&input(&fixture, &wide).to_parse_request(), &deadline())
        .unwrap();
    let exact = limits_with_syntax_records(required);
    let frontend = analyzer(&native, case());
    let request = input(&fixture, &exact);
    let (exact_output, artifact) = frontend
        .analyze_and_capture(
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(artifact.syntax_fact_count(), required);
    assert_eq!(
        exact_output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.flags.is_empty())
            .count(),
        6
    );
    assert_eq!(
        exact_output.document(),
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
        matches!(frontend.prepare_artifact(&input(&fixture, &short), &deadline()), Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit })) if observed == required && limit == required - 1)
    );
}

#[test]
fn absent_ambiguous_misparented_and_malformed_literal_proofs_keep_structure_and_key_gap() {
    let text = "const value=1; consume({ ['good']: value, ['target' as 'annotation']: value });";
    let (fixture, parsed, baseline) = frame(text);
    let start = text.find("['target'").unwrap();
    let name = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == NAME
                && fact.span().start_byte() == u64::try_from(start).unwrap()
        })
        .unwrap();
    let declaration = parsed
        .facts()
        .iter()
        .find(|fact| Some(fact.local_id()) == name.parent())
        .unwrap();
    let literal = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == LITERAL && fact.parent() == Some(name.local_id())
        })
        .unwrap();
    for fault in ["missing", "duplicate", "parent", "malformed", "annotation"] {
        let mut facts = parsed.facts().to_vec();
        if fault == "missing" {
            facts.retain(|fact| fact.local_id() != literal.local_id());
        } else if fault == "duplicate" {
            facts.push(SyntaxFact::new(
                facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1,
                literal.parent(),
                literal.kind(),
                literal.span(),
                literal.depth(),
                literal.syntax_kind().clone(),
            ));
        } else {
            let span = if fault == "malformed" {
                SourceSpan::new(
                    literal.span().file(),
                    literal.span().start_byte(),
                    literal.span().end_byte() - 1,
                )
                .unwrap()
            } else if fault == "annotation" {
                let offset = text.find("'annotation'").unwrap();
                SourceSpan::new(
                    literal.span().file(),
                    u64::try_from(offset).unwrap(),
                    u64::try_from(offset + "'annotation'".len()).unwrap(),
                )
                .unwrap()
            } else {
                literal.span()
            };
            *facts
                .iter_mut()
                .find(|fact| fact.local_id() == literal.local_id())
                .unwrap() = SyntaxFact::new(
                literal.local_id(),
                if fault == "parent" {
                    Some(declaration.local_id())
                } else {
                    literal.parent()
                },
                literal.kind(),
                span,
                if fault == "parent" {
                    declaration.depth() + 1
                } else {
                    literal.depth()
                },
                literal.syntax_kind().clone(),
            );
        }
        let output = replay(&fixture, &parsed, facts);
        let field = member(output.document(), declaration.span());
        assert_eq!(field.canonical_name, "<computed-property>", "{fault}");
        assert_eq!(field.flags, [EntityFlag::Synthetic]);
        assert_eq!(key_gaps(output.document(), declaration.span()), 1);
        assert!(
            output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity.canonical_name == "good"
                    && entity.flags.is_empty())
        );
        assert_eq!(
            expression_sites(output.document()),
            expression_sites(baseline.document()),
            "{fault}"
        );
    }
}

#[test]
fn evaluation_required_and_invalid_decoded_names_remain_computed_without_shifting_old_members() {
    let text = "const value=1, key='x'; consume({ plain: value, value, [key]: value, [choose(key)]: value, ['a'+'b']: value, [`prefix${key}`]: value, ['']: value, ['\\n']: value, run(arg) { return arg } });";
    let (fixture, parsed, output) = frame(text);
    let fallback = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() != LITERAL)
            .cloned()
            .collect(),
    );
    assert_eq!(
        expression_sites(output.document()),
        expression_sites(fallback.document())
    );
    let computed = output
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Field && entity.canonical_name == "<computed-property>"
        })
        .collect::<Vec<_>>();
    assert_eq!(computed.len(), 6);
    for member in computed {
        assert_eq!(member.flags, [EntityFlag::Synthetic]);
        assert_eq!(
            key_gaps(
                output.document(),
                member.evidence.source.as_ref().unwrap().span()
            ),
            1
        );
    }
    let refined = text.replace("[key]: value", "['known']: value");
    let (_, _, known) = frame(&refined);
    for raw in [
        "[choose(key)]",
        "['a'+'b']",
        "[`prefix${key}`]",
        "['']",
        "['\\n']",
    ] {
        let select = |document: &NormalizedIrDocument| {
            document
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Field && entity.display_name == raw)
                .unwrap()
                .id
        };
        assert_eq!(
            select(output.document()),
            select(known.document()),
            "{raw} retains its computed ordinal"
        );
    }
    for (kind, name) in [
        (EntityKind::Field, "plain"),
        (EntityKind::Field, "value"),
        (EntityKind::Method, "run"),
        (EntityKind::Parameter, "arg"),
    ] {
        let select = |document: &NormalizedIrDocument| {
            document
                .entities
                .iter()
                .find(|entity| entity.kind == kind && entity.canonical_name == name)
                .map(|entity| (entity.id, entity.container))
                .unwrap()
        };
        assert_eq!(select(output.document()), select(known.document()));
    }
    let bound = 4096;
    let text = format!(
        "const value=1; const object={{ ['{}']: value }};",
        "x".repeat(bound)
    );
    let native = Arc::new(provider());
    let fixture = Fixture::new(case(), text.as_bytes());
    let defaults = limits();
    let mut ir = defaults.ir().clone();
    ir.max_string_bytes = bound;
    let budget = AnalysisLimits::new(
        defaults.max_source_bytes(),
        defaults.max_syntax_nodes(),
        defaults.max_syntax_depth(),
        defaults.max_embedded_ranges(),
        defaults.max_reported_memory_bytes(),
        defaults.syntax_stream().clone(),
        defaults.ir_stream().clone(),
        ir,
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, case()),
        &input(&fixture, &budget),
        &ExtensionSupport::default(),
    );
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field)
    );
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Entities
                && gap.detail == "typescript-object-member-structure-unavailable")
    );
}
