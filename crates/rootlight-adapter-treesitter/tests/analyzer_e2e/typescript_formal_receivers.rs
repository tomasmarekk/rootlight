//! Native formal receiver reads require fresh source and independent owner facts.
//! Nested object/template expressions keep lexical Parameter targets without
//! resolving member names; a separate supported key-operation profile records
//! runtime uncertainty for a proved direct Parameter-member key.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, SyntaxKindLabel, execute_parse,
    testkit::MockParseProvider,
};
use rootlight_ir::{ContainerRef, EntityRecord, NormalizedIrDocument};

fn case(tsx: bool) -> LanguageCase {
    LanguageCase {
        path: if tsx {
            "src/formal.tsx"
        } else {
            "src/formal.ts"
        },
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn source(formal: &str) -> String {
    format!(
        "// λ😀\ndescribe('formal', () => {{ function makeInstance({formal}) {{ return new Vue({{ template: `<div>${{options.parentTemp}}</div>`, data: {{ attrs: {{ [options.attr]: options.value }} }}, components: {{ comp: {{ template: options.childTemp }} }} }}).$mount(); }} }});\n"
    )
}

fn input<'a>(
    fixture: &'a Fixture,
    selected: LanguageCase,
    encoding: &str,
    budget: &'a AnalysisLimits,
) -> AnalysisRequest<'a> {
    AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(selected),
        EncodingId::new(encoding).unwrap(),
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        budget,
    )
    .unwrap()
    .with_generated_status(false)
}

fn frame(
    bytes: &[u8],
    selected: LanguageCase,
    encoding: &str,
) -> (Fixture, ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let fixture = Fixture::new(selected, bytes);
    let budget = limits();
    let request = input(&fixture, selected, encoding, &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, selected),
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
        language(case(false)),
        case(false).frontend,
        content_hash(BINARY_SEED),
    )
    .unwrap();
    let budget = limits();
    analyze(
        &frontend,
        &input(fixture, case(false), "utf-8", &budget),
        &ExtensionSupport::default(),
    )
}

fn own_parameter<'a>(
    document: &'a NormalizedIrDocument,
    span: SourceSpan,
    name: &str,
    owner: &str,
) -> &'a EntityRecord {
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == span)
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1, "one Parameter own NAME at {span:?}");
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("own Parameter definition resolves")
    };
    let parameter = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(parameter.kind, EntityKind::Parameter);
    assert_eq!(parameter.canonical_name, name);
    let Some(ContainerRef::Entity(function)) = parameter.container else {
        panic!("Parameter retains actual Function")
    };
    let function = document
        .entities
        .iter()
        .find(|entity| entity.id == function)
        .unwrap();
    assert_eq!(function.kind, EntityKind::Function);
    assert_eq!(function.canonical_name, owner);
    assert_eq!(definitions[0].evidence.source, parameter.evidence.source);
    parameter
}

fn assert_bound(
    document: &NormalizedIrDocument,
    parameter: &EntityRecord,
    span: SourceSpan,
    bytes: &[u8],
    name: &str,
) {
    let reads = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference && site.source.span() == span)
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 1, "one written receiver read at {span:?}");
    let read = reads[0];
    assert_eq!(read.syntax_kind, "typescript.identifier.reference");
    assert_eq!(
        read.target,
        OccurrenceTarget::Resolved {
            symbol: parameter.id
        }
    );
    let Some(ContainerRef::Entity(owner)) = parameter.container else {
        unreachable!()
    };
    assert_eq!(read.enclosing, Some(owner));
    assert_eq!(read.provenance, parameter.provenance);
    assert_eq!(read.source.content_hash(), content_hash(bytes));
    assert_eq!(read.syntactic_text_hash, content_hash(name.as_bytes()));
    assert_eq!(read.evidence.source.as_ref(), Some(&read.source));
    assert_eq!(
        read.id,
        rootlight_ir::derive_occurrence_record_id(read).unwrap()
    );
    let edges = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(read.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].object, RelationEndpoint::Entity(parameter.id));
    assert_eq!(edges[0].provenance, parameter.provenance);
    assert_eq!(edges[0].evidence.source.as_ref(), Some(&read.source));
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Occurrence(read.id))
    );
}

#[test]
fn nested_typescript_and_tsx_plain_or_typed_formals_bind_all_four_receiver_reads() {
    for tsx in [false, true] {
        for formal in [
            "options",
            "options: { parentTemp: string; attr: string; value: unknown; childTemp: string }",
        ] {
            let text = if tsx {
                format!("const view = <span />;\n{}", source(formal))
            } else {
                source(formal)
            };
            let (fixture, parsed, output) = frame(text.as_bytes(), case(tsx), "utf-8");
            let span = |start, end| {
                SourceSpan::new(
                    fixture.source.span().file(),
                    u64::try_from(start).unwrap(),
                    u64::try_from(end).unwrap(),
                )
                .unwrap()
            };
            let start = text.find("options").unwrap();
            let parameter = own_parameter(
                output.document(),
                span(start, start + 7),
                "options",
                "makeInstance",
            );
            let reads = text.match_indices("options.").collect::<Vec<_>>();
            assert_eq!(reads.len(), 4);
            for (start, _) in reads {
                assert_bound(
                    output.document(),
                    parameter,
                    span(start, start + 7),
                    text.as_bytes(),
                    "options",
                );
            }
            for name in ["parentTemp", "attr", "value", "childTemp"] {
                let start = text.find(&format!("options.{name}")).unwrap() + 8;
                let members = output
                    .document()
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference
                            && site.source.span() == span(start, start + name.len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(members.len(), 1);
                assert!(
                    members
                        .iter()
                        .all(|site| !matches!(site.target, OccurrenceTarget::Resolved { .. }))
                );
            }
            assert_eq!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .filter(|gap| gap.detail == "typescript-computed-key-identity-unavailable")
                    .count(),
                0
            );
            let runtime_keys = output
                .document()
                .extensions
                .iter()
                .filter(|envelope| {
                    envelope.namespace == rootlight_ir::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
                })
                .map(|envelope| {
                    rootlight_ir::decode_typescript_object_key_expression_envelope(envelope)
                        .unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(runtime_keys.len(), 1);
            assert!(
                matches!(runtime_keys[0].value, rootlight_ir::TypeScriptObjectKeyValue::RuntimeDependentParameterMember { parameter: target, .. } if target == parameter.id)
            );
            assert!(
                parsed
                    .facts()
                    .iter()
                    .any(|fact| fact.kind() == SyntaxFactKind::Signature
                        && fact.syntax_kind().as_str() == "typescript.parameters.signature"
                        && fact.span().start_byte()
                            == u64::try_from(text.find("makeInstance(").unwrap() + 12).unwrap())
            );
        }
    }
}

#[test]
fn formal_receivers_refuse_writes_binders_dynamic_scope_and_unsupported_formals() {
    for text in [
        "function refuse(options) { options = other; return options.attr; }",
        "function refuse(options) { options++; return options.attr; }",
        "function refuse(options) { eval('x'); return options.attr; }",
        "function refuse(options) { const local = 1; return options.attr; }",
        "function refuse(options) { return (() => options.attr)(); }",
        "function refuse(options) { { let options = other; options.attr; } return options.attr; }",
        "function refuse(options, options) { return options.attr; }",
        "function refuse(options = fallback) { return options.attr; }",
        "function refuse(options?: unknown) { return options.attr; }",
        "function refuse(...options) { return options.attr; }",
        "function refuse({options}) { return options.attr; }",
        "const refuse = function named(options) { return options.attr; };",
    ] {
        let (_, _, output) = frame(text.as_bytes(), case(false), "utf-8");
        let parameters = output
            .document()
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Parameter && entity.canonical_name == "options"
            })
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>();
        for (start, _) in text.match_indices("options.") {
            assert!(output.document().occurrences.iter().filter(|site| site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == u64::try_from(start).unwrap())
                .all(|site| !matches!(site.target,OccurrenceTarget::Resolved{symbol} if parameters.contains(&symbol))), "refused source: {text}");
        }
    }
}

#[test]
fn missing_altered_and_misparented_facts_withhold_only_the_unproved_receiver_family() {
    let text = format!(
        "{}\nfunction healthy(peer) {{ return peer.value; }}",
        source("options")
    );
    let (fixture, parsed, _) = frame(text.as_bytes(), case(false), "utf-8");
    let parameter_start = u64::try_from(text.find("options").unwrap()).unwrap();
    let function_start = u64::try_from(text.find("makeInstance").unwrap()).unwrap();
    let module = parsed
        .facts()
        .iter()
        .find(|fact| fact.kind() == SyntaxFactKind::Module)
        .unwrap();
    for fault in [
        "parameter-name",
        "function-name",
        "signature",
        "parameter-parent",
        "receiver-parent",
    ] {
        let mut facts = parsed.facts().to_vec();
        let selected = facts
            .iter()
            .find(|fact| match fault {
                "parameter-name" | "parameter-parent" => {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "typescript.identifier.definition"
                        && fact.span().start_byte() == parameter_start
                }
                "function-name" => {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "typescript.identifier.definition"
                        && fact.span().start_byte() == function_start
                }
                "signature" => {
                    fact.kind() == SyntaxFactKind::Signature
                        && fact.syntax_kind().as_str() == "typescript.parameters.signature"
                        && fact.span().start_byte() == function_start + 12
                }
                "receiver-parent" => {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "typescript.identifier.reference"
                        && fact.span().start_byte()
                            == u64::try_from(text.find("options.parentTemp").unwrap()).unwrap()
                }
                _ => unreachable!(),
            })
            .unwrap()
            .clone();
        if fault.ends_with("parent") {
            let replacement = SyntaxFact::new(
                selected.local_id(),
                Some(module.local_id()),
                selected.kind(),
                selected.span(),
                module.depth() + 1,
                selected.syntax_kind().clone(),
            );
            *facts
                .iter_mut()
                .find(|fact| fact.local_id() == selected.local_id())
                .unwrap() = replacement;
        } else if fault == "signature" {
            let replacement = SyntaxFact::new(
                selected.local_id(),
                selected.parent(),
                selected.kind(),
                selected.span(),
                selected.depth(),
                SyntaxKindLabel::new("typescript.unproven_formals.signature").unwrap(),
            );
            *facts
                .iter_mut()
                .find(|fact| fact.local_id() == selected.local_id())
                .unwrap() = replacement;
        } else {
            facts.retain(|fact| fact.local_id() != selected.local_id());
        }
        let output = replay(&fixture, &parsed, facts);
        for (start, _) in text.match_indices("options.") {
            assert!(
                output
                    .document()
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Reference
                        && site.source.span().start_byte() == u64::try_from(start).unwrap())
                    .all(|site| !matches!(site.target, OccurrenceTarget::Resolved { .. })),
                "fault {fault}"
            );
        }
        let start = text.find("peer").unwrap();
        let receiver = text.find("peer.value").unwrap();
        let span = |start, end| {
            SourceSpan::new(
                fixture.source.span().file(),
                u64::try_from(start).unwrap(),
                u64::try_from(end).unwrap(),
            )
            .unwrap()
        };
        let parameter = own_parameter(output.document(), span(start, start + 4), "peer", "healthy");
        assert_bound(
            output.document(),
            parameter,
            span(receiver, receiver + 4),
            text.as_bytes(),
            "peer",
        );
    }
    let changed = text.replace("options.", "foreign.");
    assert_eq!(changed.len(), text.len());
    let current = fixture.rewrite(changed.as_bytes());
    let output = replay(&current, &parsed, parsed.facts().to_vec());
    for (start, _) in changed.match_indices("foreign.") {
        assert!(
            output
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span().start_byte() == u64::try_from(start).unwrap()
                })
                .all(|site| !matches!(site.target, OccurrenceTarget::Resolved { .. }))
        );
    }
}

#[test]
fn formal_receivers_preserve_encoded_physical_ranges_and_cancellation() {
    let text = source("options");
    for encoding in ["utf-8", "utf-16le", "utf-16be"] {
        let bytes = match encoding {
            "utf-8" => [b"\xef\xbb\xbf".as_slice(), text.as_bytes()].concat(),
            "utf-16le" => std::iter::once(0xfeff)
                .chain(text.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect(),
            "utf-16be" => std::iter::once(0xfeff)
                .chain(text.encode_utf16())
                .flat_map(u16::to_be_bytes)
                .collect(),
            _ => unreachable!(),
        };
        let (fixture, _, output) = frame(&bytes, case(false), encoding);
        let offset = |start: usize| {
            if encoding == "utf-8" {
                u64::try_from(3 + start).unwrap()
            } else {
                u64::try_from(2 + text[..start].encode_utf16().count() * 2).unwrap()
            }
        };
        let span = |start, end| {
            SourceSpan::new(fixture.source.span().file(), offset(start), offset(end)).unwrap()
        };
        let start = text.find("options").unwrap();
        let parameter = own_parameter(
            output.document(),
            span(start, start + 7),
            "options",
            "makeInstance",
        );
        for (start, _) in text.match_indices("options.") {
            assert_bound(
                output.document(),
                parameter,
                span(start, start + 7),
                &bytes,
                "options",
            );
        }
    }
    let fixture = Fixture::new(case(false), text.as_bytes());
    let budget = limits();
    let (frontend, parser) = counting_analyzer(case(false), ParseTestBehavior::CancelAfterParse);
    let cancellation = Cancellation::new();
    assert!(matches!(
        execute_analysis(
            &frontend,
            &input(&fixture, case(false), "utf-8", &budget),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation
        ),
        Err(AdapterError::Cancelled {
            reason: CancellationReason::ClientRequest
        })
    ));
    assert_eq!(parser.invocations.load(Ordering::Relaxed), 1);
}
