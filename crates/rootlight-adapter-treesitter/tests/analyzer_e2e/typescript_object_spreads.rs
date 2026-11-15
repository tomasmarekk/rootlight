//! Object spreads retain authored source operations with an unexpanded property set.
//! Operand evaluation, existing Field identities and written order remain separate
//! from the runtime properties that a spread might copy.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse, testkit::MockParseProvider,
};
use rootlight_ir::{
    NormalizedIrDocument, TYPESCRIPT_OBJECT_SPREAD_NAMESPACE, TypeScriptObjectSpread,
    TypeScriptObjectSpreadProperties, decode_typescript_object_spread_envelope,
};

const SPREAD: &str = "typescript.source_object_spread.signature";
const OPERAND: &str = "typescript.source_object_spread_operand.signature";
const GAP: &str = "typescript-object-member-structure-unavailable";

fn case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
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
    encoding: &str,
    path: &'static str,
) -> (Fixture, ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let selected = case(path);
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
    let selected = case("src/spreads.ts");
    let frontend = TreeSitterAnalyzer::new(
        Arc::new(mock),
        producer_identity(),
        language(selected),
        selected.frontend,
        content_hash(BINARY_SEED),
    )
    .unwrap();
    let budget = limits();
    let output = analyze(
        &frontend,
        &input(fixture, selected, "utf-8", &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    output
}

fn spreads(document: &NormalizedIrDocument) -> Vec<(SourceRef, TypeScriptObjectSpread)> {
    let mut output = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == TYPESCRIPT_OBJECT_SPREAD_NAMESPACE)
        .map(|envelope| {
            let spread = decode_typescript_object_spread_envelope(envelope).unwrap();
            assert_eq!(
                spread.properties,
                TypeScriptObjectSpreadProperties::Unexpanded
            );
            let source = envelope.evidence.source.clone().unwrap();
            let object = document
                .entities
                .iter()
                .find(|entity| entity.id == spread.object)
                .unwrap();
            assert_eq!(object.kind, EntityKind::Struct);
            assert_eq!(object.canonical_name, "<object-literal>");
            assert_eq!(object.flags, [EntityFlag::Synthetic]);
            assert_eq!(object.provenance, envelope.provenance);
            let object_source = object.evidence.source.as_ref().unwrap();
            assert_eq!(object_source.content_hash(), source.content_hash());
            assert!(object_source.span().start_byte() < source.span().start_byte());
            assert!(source.span().end_byte() < object_source.span().end_byte());
            assert!(
                !document
                    .entities
                    .iter()
                    .any(|entity| entity.evidence.source.as_ref() == Some(&source))
            );
            assert!(
                !document
                    .occurrences
                    .iter()
                    .any(|site| site.role == OccurrenceRole::Definition
                        && site.evidence.source.as_ref() == Some(&source))
            );
            assert!(
                !document
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.domain == FactDomain::Entities
                        && gap.detail == GAP
                        && gap.source == source)
            );
            (source, spread)
        })
        .collect::<Vec<_>>();
    output.sort_by_key(|(source, _)| source.span());
    output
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
            .collect::<Vec<_>>()
    );
}

#[test]
fn original_vue_nine_file_spread_forms_retain_all_twenty_one_written_operands() {
    let cases = [
        (
            "packages/compiler-sfc/src/compileScript.ts",
            "const a={...script,content,map,bindings}; const allBindings={...scriptBindings,...setupBindings}; const b={...scriptSetup,bindings:bindingMetadata}; parseHTML(content,{...webCompilerOptions,start(tag,attrs){}});",
            5,
        ),
        (
            "packages/compiler-sfc/src/compileStyle.ts",
            "doCompileStyle({...options,isAsync:false}); Promise.resolve(doCompileStyle({...options,isAsync:true})); const postCSSOptions={...postcssOptions,to:filename,from:filename};",
            3,
        ),
        (
            "packages/compiler-sfc/src/prefixIdentifiers.ts",
            "parseExpression(source,{...babelOptions,plugins});",
            1,
        ),
        (
            "packages/compiler-sfc/src/stylePreprocessors.ts",
            "const finalOptions={...options,data:getSource(source,options.filename,options.additionalData)}; scss(source,map,{...options,indentedSyntax:true}); less.render(source,{...options,syncImport:true},(err,output)=>{});",
            3,
        ),
        (
            "packages/compiler-sfc/test/util.ts",
            "const sfc=parse({...parseOptions,source}); compileScript(sfc,{id:mockId,...options});",
            2,
        ),
        (
            "src/core/observer/dep.ts",
            "Dep.target.onTrack({effect:Dep.target,...info}); sub.onTrigger({effect:subs[i],...info});",
            2,
        ),
        (
            "src/v3/apiWatch.ts",
            "doWatch(effect,null,(__DEV__?{...options,flush:'post'}:{flush:'post'}) as WatchOptionsBase); doWatch(effect,null,(__DEV__?{...options,flush:'sync'}:{flush:'sync'}) as WatchOptionsBase);",
            2,
        ),
        (
            "test/unit/modules/compiler/codegen.spec.ts",
            "generate(ast,{...baseOptions,bindings:{Foo:BindingTypes.SETUP_CONST}}); generate(ast,{...baseOptions,bindings:{form:BindingTypes.SETUP_CONST}});",
            2,
        ),
        (
            "types/test/v3/define-component-test.tsx",
            "const Parent=defineComponent({props:{...Child.props,foo:String}});",
            1,
        ),
    ];
    let mut total = 0;
    let mut members = 0;
    for (path, text, expected) in cases {
        let (_, parsed, output) = frame(text.as_bytes(), "utf-8", path);
        let retained = spreads(output.document());
        assert_eq!(retained.len(), expected, "{path}");
        assert_eq!(
            parsed
                .facts()
                .iter()
                .filter(|fact| fact.syntax_kind().as_str() == SPREAD)
                .count(),
            expected
        );
        for (source, spread) in retained {
            let full = &text[usize::try_from(source.span().start_byte()).unwrap()
                ..usize::try_from(source.span().end_byte()).unwrap()];
            let operand = &text[usize::try_from(spread.operand.start_byte()).unwrap()
                ..usize::try_from(spread.operand.end_byte()).unwrap()];
            assert_eq!(full.strip_prefix("..."), Some(operand));
            members += usize::from(operand == "Child.props");
        }
        assert!(
            !output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == GAP)
        );
        total += expected;
    }
    assert_eq!(total, 21);
    assert_eq!(members, 1);
}

#[test]
fn mixed_repeated_adjacent_and_nested_spreads_preserve_all_fields_and_evaluation_sites() {
    let text = "const key='k', value=1, first=source, second=source; const object={same:value,...first,...first,same:value,[key]:value,value,run(arg){return arg},...copy(second),nested:{...Child.props,after:value},...((flag?first:second))};";
    let (fixture, parsed, output) = frame(text.as_bytes(), "utf-8", "src/spreads.ts");
    let baseline = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| !matches!(fact.syntax_kind().as_str(), SPREAD | OPERAND))
            .cloned()
            .collect(),
    );
    assert_portable_facts_equal(baseline.document(), output.document());
    let retained = spreads(output.document());
    assert_eq!(retained.len(), 5);
    assert_eq!(
        baseline
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == GAP)
            .count(),
        5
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
    let first = &retained[0];
    let repeated = &retained[1];
    assert_eq!(first.1.object, repeated.1.object);
    assert!(first.0.span().end_byte() < repeated.0.span().start_byte());
    assert_ne!(retained[3].1.object, first.1.object);
    assert!(
        output
            .document()
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte()
                    == u64::try_from(text.find("copy(second)").unwrap()).unwrap())
    );
    let before = frame(
        b"consume({plain:value,value,run(arg){return arg}});",
        "utf-8",
        "src/spreads.ts",
    )
    .2;
    let after = frame(
        b"consume({...first,plain:value,...second,value,run(arg){return arg}});",
        "utf-8",
        "src/spreads.ts",
    )
    .2;
    for (kind, name) in [
        (EntityKind::Field, "plain"),
        (EntityKind::Field, "value"),
        (EntityKind::Method, "run"),
        (EntityKind::Parameter, "arg"),
    ] {
        let select = |document: &NormalizedIrDocument| {
            let entity = document
                .entities
                .iter()
                .find(|entity| entity.kind == kind && entity.canonical_name == name)
                .unwrap();
            (entity.id, entity.container)
        };
        assert_eq!(
            select(before.document()),
            select(after.document()),
            "{name}"
        );
    }
}

#[test]
fn missing_duplicate_wrong_parent_kind_depth_and_partial_operand_keep_the_structural_gap() {
    let text = "const first=source; const object={...first,nested:{...Child.props},after:value};";
    let (fixture, parsed, baseline) = frame(text.as_bytes(), "utf-8", "src/spreads.ts");
    let target_start = u64::try_from(text.find("...Child.props").unwrap()).unwrap();
    for label in [SPREAD, OPERAND] {
        let target = parsed
            .facts()
            .iter()
            .find(|fact| {
                fact.syntax_kind().as_str() == label && fact.span().start_byte() >= target_start
            })
            .unwrap();
        for fault in [
            "missing",
            "duplicate",
            "parent",
            "kind",
            "depth",
            "shortened",
        ] {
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
                let span = if fault == "shortened" {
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
                    if fault == "parent" {
                        None
                    } else {
                        target.parent()
                    },
                    if fault == "kind" {
                        SyntaxFactKind::Occurrence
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
            assert_eq!(spreads(output.document()).len(), 1, "{label} {fault}");
            assert!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.detail == GAP && gap.source.span().start_byte() == target_start)
            );
        }
    }
}

#[test]
fn array_call_and_destructuring_spreads_remain_separate_from_direct_object_operations() {
    let text = "const array=[...items]; invoke(...items); const { ...rest }=source; function run(...args){return args}; const object={...null,...(copy()),...(flag?first:second),...{value:1}};";
    let (_, _, output) = frame(text.as_bytes(), "utf-8", "src/spreads.ts");
    assert_eq!(spreads(output.document()).len(), 4);
    for text in ["const object={...};", "const object={...value;"] {
        let (_, _, output) = frame(text.as_bytes(), "utf-8", "src/spreads.ts");
        assert!(spreads(output.document()).is_empty());
    }
}

#[test]
fn utf16_prefix_comments_exact_required_floor_and_artifact_replay_keep_physical_operand() {
    for prefix in ["", "// λ😀\r\n"] {
        let text = format!("{prefix}const object={{... /* gap */ Child.props}};\r\n");
        let bytes = std::iter::once(0xfeff)
            .chain(text.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let (fixture, _, output) = frame(&bytes, "utf-16le", "src/spreads.ts");
        let retained = spreads(output.document());
        assert_eq!(retained.len(), 1);
        let physical =
            |position| u64::try_from(2 + text[..position].encode_utf16().count() * 2).unwrap();
        let start = text.find("...").unwrap();
        let operand = text.find("Child.props").unwrap();
        assert_eq!(retained[0].0.span().start_byte(), physical(start));
        assert_eq!(retained[0].1.operand.start_byte(), physical(operand));
        assert_eq!(
            retained[0].1.operand.end_byte(),
            physical(operand + "Child.props".len())
        );
        assert_eq!(
            retained[0].0.span().end_byte(),
            retained[0].1.operand.end_byte()
        );
        let native = Arc::new(provider());
        let frontend = analyzer(&native, case("src/spreads.ts"));
        let budget = limits();
        let required = native
            .required_syntax_fact_count(
                &input(&fixture, case("src/spreads.ts"), "utf-16le", &budget).to_parse_request(),
                &deadline(),
            )
            .unwrap();
        let exact = limits_with_syntax_records(required);
        let request = input(&fixture, case("src/spreads.ts"), "utf-16le", &exact);
        let (indexed, artifact) = frontend
            .analyze_and_capture(
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(spreads(indexed.document()).len(), 1);
        assert_eq!(artifact.syntax_fact_count(), required);
        assert_eq!(
            indexed.document(),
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
        assert!(matches!(
            frontend.prepare_artifact(
                &input(&fixture, case("src/spreads.ts"), "utf-16le", &short),
                &deadline()
            ),
            Err(AdapterError::Sink(SinkError::StreamLimit {
                resource: ResourceKind::RequiredSyntaxFacts,
                ..
            }))
        ));
        let cancelled = deadline();
        cancelled.cancel(CancellationReason::ClientRequest);
        assert!(matches!(
            frontend.analyze_from_artifact(
                &request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &cancelled
            ),
            Err(AdapterError::Cancelled { .. })
        ));
    }
}

#[test]
fn extension_capacity_refusal_keeps_the_unexpanded_operation_explicitly_unavailable() {
    let text = "const object={...source};";
    let (fixture, _, baseline) = frame(text.as_bytes(), "utf-8", "src/spreads.ts");
    assert_eq!(spreads(baseline.document()).len(), 1);
    let native = Arc::new(provider());
    let base = limits();
    let mut ir = base.ir().clone();
    ir.max_extensions = baseline.document().extensions.len() - 1;
    let limited = AnalysisLimits::new(
        base.max_source_bytes(),
        base.max_syntax_nodes(),
        base.max_syntax_depth(),
        base.max_embedded_ranges(),
        base.max_reported_memory_bytes(),
        base.syntax_stream().clone(),
        base.ir_stream().clone(),
        ir,
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, case("src/spreads.ts")),
        &input(&fixture, case("src/spreads.ts"), "utf-8", &limited),
        &ExtensionSupport::default(),
    );
    assert!(spreads(output.document()).is_empty());
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == GAP)
    );
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(
                |gap| gap.detail == "typescript-object-spread-resource-limit"
                    && gap.reason == SkippedRegionReason::ResourceLimit
            )
    );
    assert_eq!(baseline.document().entities, output.document().entities);
    assert_eq!(
        baseline.document().occurrences,
        output.document().occurrences
    );
    assert_eq!(baseline.document().relations, output.document().relations);
}
