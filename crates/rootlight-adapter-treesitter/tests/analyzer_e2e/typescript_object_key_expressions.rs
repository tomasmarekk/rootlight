//! Written key expressions remain queryable even when their values are unevaluated.
//! The native source profile preserves Field identity, lexical references and static
//! key proofs; a separately certified runtime operation retains an unknown value.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, execute_parse, testkit::MockParseProvider};
use rootlight_ir::{
    NormalizedIrDocument, TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE,
    TypeScriptObjectKeyExpression, TypeScriptObjectKeyValue,
    decode_typescript_object_key_expression_envelope,
};

const METADATA: &str = "typescript.source_object_key_expression.signature";
const GAP: &str = "typescript-computed-key-identity-unavailable";

fn case() -> LanguageCase {
    LanguageCase {
        path: "src/key-expression.ts",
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

fn expressions(document: &NormalizedIrDocument) -> Vec<TypeScriptObjectKeyExpression> {
    let mut expressions = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE)
        .map(|envelope| {
            let expression = decode_typescript_object_key_expression_envelope(envelope).unwrap();
            let field = document
                .entities
                .iter()
                .find(|field| field.id == expression.field)
                .unwrap();
            assert_eq!(field.kind, EntityKind::Field);
            assert_eq!(envelope.evidence.source, field.evidence.source);
            assert_eq!(envelope.provenance, field.provenance);
            let own = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.target == (OccurrenceTarget::Resolved { symbol: field.id })
                })
                .collect::<Vec<_>>();
            assert_eq!(own.len(), 1);
            assert_eq!(own[0].source.span(), expression.bracketed_name);
            assert_eq!(own[0].evidence.source, envelope.evidence.source);
            expression
        })
        .collect::<Vec<_>>();
    expressions.sort_by_key(|expression| expression.expression);
    expressions
}

fn assert_portable_facts_equal(before: &NormalizedIrDocument, after: &NormalizedIrDocument) {
    assert_eq!(before.entities, after.entities);
    assert_eq!(before.occurrences, after.occurrences);
    assert_eq!(before.relations, after.relations);
    assert_eq!(
        before
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail != GAP)
            .collect::<Vec<_>>(),
        after
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail != GAP)
            .collect::<Vec<_>>(),
    );
}

#[test]
fn member_call_wrappers_and_literal_keys_retain_independent_unevaluated_expressions() {
    let source = "// λ😀\nfunction makeInstance(options: any) { return { [options.attr]: options.value, [select(options.attr)]: options.value, [ /* before */ ((options.attr as string)) /* after */ ]: options.value, ['known']: options.value }; }";
    let (fixture, parsed, output) = frame(source.as_bytes(), "utf-8");
    let old = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() != METADATA)
            .cloned()
            .collect(),
    );
    assert_portable_facts_equal(old.document(), output.document());
    assert!(expressions(old.document()).is_empty());
    let expressions = expressions(output.document());
    assert_eq!(expressions.len(), 4);
    assert!(
        expressions
            .iter()
            .all(|expression| expression.value == TypeScriptObjectKeyValue::Unevaluated)
    );
    assert_eq!(
        old.document().skipped_regions,
        output.document().skipped_regions
    );
    let expected = [
        "options.attr",
        "select(options.attr)",
        "((options.attr as string))",
        "'known'",
    ];
    for (expression, expected) in expressions.iter().zip(expected) {
        let span = expression.expression;
        assert_eq!(
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            expected
        );
    }
    assert_eq!(
        output
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == GAP)
            .count(),
        3
    );
    let known = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "known")
        .unwrap();
    assert!(known.flags.is_empty());
    assert!(
        expressions
            .iter()
            .any(|expression| expression.field == known.id)
    );
}

#[test]
fn missing_duplicate_misparented_and_shortened_companions_refuse_only_expression_evidence() {
    let source = "function makeInstance(options: any, peer: any) { return { [peer.attr]: peer.value, [options.attr]: options.value }; }";
    let (fixture, parsed, baseline) = frame(source.as_bytes(), "utf-8");
    let target_start = u64::try_from(source.find("[options.attr]").unwrap() + 1).unwrap();
    let target = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == METADATA && fact.span().start_byte() == target_start
        })
        .unwrap();
    let peer = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == METADATA && fact.local_id() != target.local_id()
        })
        .unwrap();
    let peer_definition = parsed
        .facts()
        .iter()
        .find(|fact| Some(fact.local_id()) == peer.parent())
        .unwrap();
    for fault in [
        "missing",
        "duplicate",
        "parent",
        "shortened",
        "depth",
        "kind",
    ] {
        let mut facts = parsed.facts().to_vec();
        if fault == "missing" {
            facts.retain(|fact| fact.local_id() != target.local_id());
        } else if fault == "duplicate" {
            let id = facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1;
            facts.push(SyntaxFact::new(
                id,
                target.parent(),
                target.kind(),
                target.span(),
                target.depth(),
                target.syntax_kind().clone(),
            ));
        } else {
            let span = if fault == "shortened" {
                SourceSpan::new(target.span().file(), target_start, target_start + 7).unwrap()
            } else {
                target.span()
            };
            let parent = if fault == "parent" {
                Some(peer_definition.local_id())
            } else {
                target.parent()
            };
            let depth = if fault == "parent" {
                peer_definition.depth() + 1
            } else if fault == "depth" {
                target.depth() + 1
            } else {
                target.depth()
            };
            *facts
                .iter_mut()
                .find(|fact| fact.local_id() == target.local_id())
                .unwrap() = SyntaxFact::new(
                target.local_id(),
                parent,
                if fault == "kind" {
                    rootlight_adapter_sdk::SyntaxFactKind::Occurrence
                } else {
                    target.kind()
                },
                span,
                depth,
                target.syntax_kind().clone(),
            );
        }
        let output = replay(&fixture, &parsed, facts);
        assert_portable_facts_equal(baseline.document(), output.document());
        let retained = expressions(output.document());
        assert!(
            retained
                .iter()
                .all(|expression| expression.expression.start_byte() != target_start)
        );
        if fault == "parent" {
            assert!(
                retained.is_empty(),
                "ambiguous peer companion cannot donate authority"
            );
        } else {
            assert_eq!(retained.len(), 1, "{fault}");
        }
        assert_eq!(
            output
                .document()
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == GAP)
                .count(),
            2 - retained.len()
        );
    }
}

#[test]
fn utf16_prefix_edits_project_all_three_ranges_to_physical_source() {
    let body = "function makeInstance(options: any) { return { [ /* a */ options.attr /* b */ ]: options.value }; }\r\n";
    for prefix in ["", "// λ😀\r\n"] {
        let text = format!("{prefix}{body}");
        let bytes = std::iter::once(0xfeff)
            .chain(text.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let (_, _, output) = frame(&bytes, "utf-16le");
        let expressions = expressions(output.document());
        assert_eq!(expressions.len(), 1);
        let expression = expressions[0];
        assert!(matches!(
            expression.value,
            TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. }
        ));
        let physical =
            |position| u64::try_from(2 + text[..position].encode_utf16().count() * 2).unwrap();
        let name_start = text.find("[ /* a */").unwrap();
        let name_end = text.find("]: options.value").unwrap() + 1;
        let expression_start = text.find("options.attr").unwrap();
        assert_eq!(expression.bracketed_name.start_byte(), physical(name_start));
        assert_eq!(expression.bracketed_name.end_byte(), physical(name_end));
        assert_eq!(
            expression.expression.start_byte(),
            physical(expression_start)
        );
        assert_eq!(
            expression.expression.end_byte(),
            physical(expression_start + "options.attr".len())
        );
        let field = output
            .document()
            .entities
            .iter()
            .find(|field| field.id == expression.field)
            .unwrap();
        let full = field.evidence.source.as_ref().unwrap().span();
        assert_eq!(full.start_byte(), physical(name_start));
        assert_eq!(
            full.end_byte(),
            physical(text.find("options.value").unwrap() + "options.value".len())
        );
        assert!(
            !output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == GAP && gap.source.span() == full)
        );
    }
}

#[test]
fn original_vue_parameter_member_key_records_runtime_uncertainty_without_static_identity() {
    let source = r#"describe('bind object with special attribute', () => {
    function makeInstance(options) {
      return new Vue({
        template: `<div>${options.parentTemp}</div>`,
        data: {
          attrs: {
            [options.attr]: options.value
          }
        },
        components: {
          comp: {
            template: options.childTemp
          }
        }
      }).$mount()
    }
})"#;
    let (fixture, parsed, output) = frame(source.as_bytes(), "utf-8");
    let prior = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| {
                !fact
                    .syntax_kind()
                    .as_str()
                    .starts_with("typescript.source_object_parameter_member_")
            })
            .cloned()
            .collect(),
    );
    assert_portable_facts_equal(prior.document(), output.document());
    let records = expressions(output.document());
    assert_eq!(records.len(), 1);
    let parameter = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Parameter && entity.canonical_name == "options")
        .unwrap();
    let start = u64::try_from(source.find("[options.attr]").unwrap()).unwrap();
    assert_eq!(
        records[0].value,
        TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
            parameter: parameter.id,
            receiver: SourceSpan::new(fixture.source.span().file(), start + 1, start + 8).unwrap(),
            member_name: SourceSpan::new(fixture.source.span().file(), start + 9, start + 13)
                .unwrap(),
        }
    );
    let field = output
        .document()
        .entities
        .iter()
        .find(|field| field.id == records[0].field)
        .unwrap();
    assert_eq!(field.canonical_name, "<computed-property>");
    assert_eq!(field.display_name, "[options.attr]");
    assert_eq!(field.flags, [EntityFlag::Synthetic]);
    assert_eq!(
        expressions(prior.document())[0].value,
        TypeScriptObjectKeyValue::Unevaluated
    );
    assert_eq!(
        prior
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == GAP)
            .count(),
        1
    );
    assert_eq!(
        output
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == GAP)
            .count(),
        0
    );
    assert_eq!(
        prior
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail != GAP)
            .collect::<Vec<_>>(),
        output
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail != GAP)
            .collect::<Vec<_>>(),
    );
    assert!(output.document().occurrences.iter().any(|site| site.role
        == OccurrenceRole::Reference
        && site.source.span()
            == SourceSpan::new(fixture.source.span().file(), start + 9, start + 13).unwrap()
        && !matches!(site.target, OccurrenceTarget::Resolved { .. })));
}

#[test]
fn runtime_member_companion_faults_keep_generic_expression_and_restore_exact_key_gap() {
    let source =
        "function makeInstance(options: any) { return { [options.attr]: options.value }; }";
    let (fixture, parsed, baseline) = frame(source.as_bytes(), "utf-8");
    assert!(matches!(
        expressions(baseline.document())[0].value,
        TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. }
    ));
    for label in [
        "typescript.source_object_parameter_member_key.signature",
        "typescript.source_object_parameter_member_receiver.signature",
        "typescript.source_object_parameter_member_name.signature",
    ] {
        let target = parsed
            .facts()
            .iter()
            .find(|fact| fact.syntax_kind().as_str() == label)
            .unwrap();
        for fault in ["missing", "duplicate", "kind", "span", "parent", "depth"] {
            let mut facts = parsed.facts().to_vec();
            if fault == "missing" {
                facts.retain(|fact| fact.local_id() != target.local_id());
            } else if fault == "duplicate" {
                facts.push(SyntaxFact::new(
                    facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1,
                    target.parent(),
                    target.kind(),
                    target.span(),
                    target.depth(),
                    target.syntax_kind().clone(),
                ));
            } else {
                let parent = if fault == "parent" {
                    None
                } else {
                    target.parent()
                };
                let span = if fault == "span" {
                    SourceSpan::new(
                        target.span().file(),
                        target.span().start_byte(),
                        target.span().end_byte() - 1,
                    )
                    .unwrap()
                } else {
                    target.span()
                };
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == target.local_id())
                    .unwrap() = SyntaxFact::new(
                    target.local_id(),
                    parent,
                    if fault == "kind" {
                        rootlight_adapter_sdk::SyntaxFactKind::Occurrence
                    } else {
                        target.kind()
                    },
                    span,
                    if fault == "depth" {
                        target.depth() + 1
                    } else {
                        target.depth()
                    },
                    target.syntax_kind().clone(),
                );
            }
            let output = replay(&fixture, &parsed, facts);
            assert_portable_facts_equal(baseline.document(), output.document());
            let retained = expressions(output.document());
            assert_eq!(retained.len(), 1, "{label} {fault}");
            assert_eq!(
                retained[0].value,
                TypeScriptObjectKeyValue::Unevaluated,
                "{label} {fault}"
            );
            assert_eq!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .filter(|gap| gap.detail == GAP)
                    .count(),
                1
            );
        }
    }
}

#[test]
fn unsupported_key_shapes_or_unproved_parameter_bindings_keep_unevaluated_gap() {
    for key in [
        "options?.attr",
        "options[key]",
        "options.child.attr",
        "select(options.attr)",
        "(options.attr)",
        "options.attr as string",
    ] {
        let source = format!(
            "function makeInstance(options: any) {{ return {{ [{key}]: options.value }}; }}"
        );
        let (_, parsed, output) = frame(source.as_bytes(), "utf-8");
        assert_eq!(
            expressions(output.document())[0].value,
            TypeScriptObjectKeyValue::Unevaluated,
            "{key}"
        );
        assert!(
            parsed.facts().iter().all(|fact| fact.syntax_kind().as_str()
                != "typescript.source_object_parameter_member_key.signature"),
            "{key}"
        );
        assert_eq!(
            output
                .document()
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == GAP)
                .count(),
            1
        );
    }
    for source in [
        "const options=source; const object={ [options.attr]: options.value };",
        "function makeInstance(options?: any) { return { [options.attr]: options.value }; }",
        "function makeInstance(options = source) { return { [options.attr]: options.value }; }",
        "function makeInstance(...options: any[]) { return { [options.attr]: options.value }; }",
        "function makeInstance(options: any) { let options=other; return { [options.attr]: options.value }; }",
        "function makeInstance(options: any) { options=other; return { [options.attr]: options.value }; }",
    ] {
        let (_, _, output) = frame(source.as_bytes(), "utf-8");
        assert_eq!(
            expressions(output.document())[0].value,
            TypeScriptObjectKeyValue::Unevaluated,
            "{source}"
        );
        assert_eq!(
            output
                .document()
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == GAP)
                .count(),
            1
        );
    }
}
