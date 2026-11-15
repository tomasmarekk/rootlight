//! Computed object members describe written structure without evaluating keys.
//! Source-owned Field certificates must preserve all prior expression evidence.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, execute_parse, testkit::MockParseProvider};
use rootlight_ir::{ContainerRef, NormalizedIrDocument};

const DECLARATION: &str = "typescript.source_object_computed_field.declaration";
const DEFINITION: &str = "typescript.source_object_computed_field.definition";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";
const SOURCE: &str = "const value = 1, key = 'x', keys = source; const object = { [key]: value, [keys.item]: value, [(key as string)]: value, [select(key)]: value, [key]: value };";

fn case() -> LanguageCase {
    LanguageCase {
        path: "src/computed.ts",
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

fn assert_member(
    document: &NormalizedIrDocument,
    full: SourceSpan,
    name: SourceSpan,
    raw: &str,
) -> SymbolId {
    let members = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Field
                && entity.evidence.source.as_ref().map(SourceRef::span) == Some(full)
        })
        .collect::<Vec<_>>();
    assert_eq!(members.len(), 1);
    let member = members[0];
    assert_eq!(member.canonical_name, "<computed-property>");
    assert_eq!(member.display_name, raw);
    assert_eq!(member.flags, [EntityFlag::Synthetic]);
    let Some(ContainerRef::Entity(owner)) = member.container else {
        panic!("computed member has its native object")
    };
    let object = document
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(object.kind, EntityKind::Struct);
    assert_eq!(object.canonical_name, "<object-literal>");
    assert_eq!(object.flags, [EntityFlag::Synthetic]);
    assert_eq!(object.container, Some(ContainerRef::File(full.file())));
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: member.id })
        })
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0].syntax_kind, DEFINITION);
    assert_eq!(definitions[0].source.span(), name);
    assert_eq!(definitions[0].enclosing, Some(owner));
    assert_eq!(definitions[0].evidence.source, member.evidence.source);
    assert_eq!(
        definitions[0].source.content_hash(),
        document.files[0].content_hash
    );
    for (parent, child, evidence) in [
        (
            RelationEndpoint::File(full.file()),
            owner,
            object.evidence.source.as_ref(),
        ),
        (
            RelationEndpoint::Entity(owner),
            member.id,
            member.evidence.source.as_ref(),
        ),
    ] {
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == parent
                    && edge.object == RelationEndpoint::Entity(child)
                    && edge.evidence.source.as_ref() == evidence)
                .count(),
            1
        );
    }
    let gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.domain == FactDomain::Relations
                && gap.detail == KEY_GAP
                && gap.source.span() == full
        })
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].evidence.source, member.evidence.source);
    assert_eq!(gaps[0].provenance, member.provenance);
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Entities && gap.source.span() == full)
    );
    member.id
}

fn assert_expression_evidence_unchanged(
    before: &NormalizedIrDocument,
    after: &NormalizedIrDocument,
) {
    let expression_sites = |document: &NormalizedIrDocument| {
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
                    site.source.clone(),
                    site.enclosing,
                    site.target.clone(),
                )
            })
            .collect::<Vec<_>>();
        sites.sort_by(|left, right| {
            (&left.0, &left.1, &left.2).cmp(&(&right.0, &right.1, &right.2))
        });
        sites
    };
    assert_eq!(expression_sites(before), expression_sites(after));
    let calls = |document: &NormalizedIrDocument| {
        document
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Calls)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(calls(before), calls(after));
}

#[test]
fn diverse_and_duplicate_computed_keys_retain_written_structure_and_all_expression_sites() {
    let (fixture, parsed, output) = frame(SOURCE.as_bytes(), "utf-8");
    let baseline = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| !matches!(fact.syntax_kind().as_str(), DECLARATION | DEFINITION))
            .cloned()
            .collect(),
    );
    assert_expression_evidence_unchanged(baseline.document(), output.document());
    let mut identities = BTreeSet::new();
    for name in parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == DEFINITION)
    {
        let declaration = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == name.parent())
            .unwrap();
        let raw = &SOURCE[usize::try_from(name.span().start_byte()).unwrap()
            ..usize::try_from(name.span().end_byte()).unwrap()];
        assert!(identities.insert(assert_member(
            output.document(),
            declaration.span(),
            name.span(),
            raw
        )));
    }
    assert_eq!(identities.len(), 5);
    assert!(!output.document().relations.iter().any(|edge| edge.predicate == RelationPredicate::Calls && matches!(edge.object, RelationEndpoint::Entity(symbol) if identities.contains(&symbol))));

    let before =
        "const value=1, key='x'; consume({ plain: value, value, run(arg) { return arg } });";
    let after = "const value=1, key='x'; consume({ [key]: value, plain: value, value, run(arg) { return arg } });";
    let (_, _, old) = frame(before.as_bytes(), "utf-8");
    let (_, _, new) = frame(after.as_bytes(), "utf-8");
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
        assert_eq!(
            select(old.document()),
            select(new.document()),
            "{name} preserves its existing ordinal domain"
        );
    }
}

#[test]
fn missing_wrong_parent_and_incomplete_brackets_refuse_only_the_computed_member() {
    let text = "const value=1, peer='p', target='t'; consume({ [peer]: value, nested: { [target]: value } });";
    let (fixture, parsed, baseline) = frame(text.as_bytes(), "utf-8");
    let start = text.find("[target]").unwrap();
    let name = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == DEFINITION
                && fact.span().start_byte() == u64::try_from(start).unwrap()
        })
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
    for fault in ["missing", "parent", "bracket"] {
        let mut facts = parsed.facts().to_vec();
        if fault == "missing" {
            facts.retain(|fact| fact.local_id() != name.local_id());
        } else {
            let span = if fault == "bracket" {
                SourceSpan::new(
                    name.span().file(),
                    name.span().start_byte(),
                    name.span().end_byte() - 1,
                )
                .unwrap()
            } else {
                name.span()
            };
            *facts
                .iter_mut()
                .find(|fact| fact.local_id() == name.local_id())
                .unwrap() = SyntaxFact::new(
                name.local_id(),
                if fault == "parent" {
                    Some(scope.local_id())
                } else {
                    name.parent()
                },
                name.kind(),
                span,
                if fault == "parent" {
                    scope.depth() + 1
                } else {
                    name.depth()
                },
                name.syntax_kind().clone(),
            );
        }
        let output = replay(&fixture, &parsed, facts);
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity.evidence.source.as_ref().map(SourceRef::span)
                        == Some(declaration.span()))
        );
        assert_eq!(
            output
                .document()
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Field
                    && entity.canonical_name == "<computed-property>")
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
                    && gap.source.span() == declaration.span())
        );
        assert_expression_evidence_unchanged(baseline.document(), output.document());
    }
}

#[test]
fn utf16_computed_ranges_and_required_fact_floor_retain_the_unproven_key_gap() {
    let text = "// λ😀\r\nconst key='x', value=1; const object={ [key]: value };\r\n";
    let bytes = std::iter::once(0xfeff)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let (fixture, _, wide) = frame(&bytes, "utf-16le");
    let start = text.find("[key]").unwrap();
    let physical = |offset| u64::try_from(2 + text[..offset].encode_utf16().count() * 2).unwrap();
    let full = SourceSpan::new(
        fixture.source.span().file(),
        physical(start),
        physical(start + "[key]: value".len()),
    )
    .unwrap();
    let name = SourceSpan::new(full.file(), physical(start), physical(start + 5)).unwrap();
    assert_member(wide.document(), full, name, "[key]");
    let native = Arc::new(provider());
    let frontend = analyzer(&native, case());
    let budget = limits();
    let required = native
        .required_syntax_fact_count(
            &input(&fixture, "utf-16le", &budget).to_parse_request(),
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
    assert_member(output.document(), full, name, "[key]");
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
        matches!(frontend.prepare_artifact(&input(&fixture,"utf-16le",&short),&deadline()),Err(AdapterError::Sink(SinkError::StreamLimit{resource:ResourceKind::RequiredSyntaxFacts,observed,limit})) if observed==required && limit==required-1)
    );
}
