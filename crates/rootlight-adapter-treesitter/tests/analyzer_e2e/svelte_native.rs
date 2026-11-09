//! Svelte markup and literal child frames retain physical source ownership.
//! Template expressions, component bindings and framework execution stay gaps.

use super::*;

const CASE: LanguageCase = LanguageCase {
    name: "svelte",
    path: "src/Panel.svelte",
    frontend: "tree-sitter-svelte-ng-1.0.2",
    source: "",
    generated: false,
    body_before: "",
    body_after: "",
};

fn output(source: &str) -> AnalysisOutput {
    output_at(CASE.path, source)
}

fn output_at(path: &'static str, source: &str) -> AnalysisOutput {
    let case = LanguageCase { path, ..CASE };
    let provider = Arc::new(provider());
    let fixture = Fixture::new(case, source.as_bytes());
    let result = analyze(
        &analyzer(&provider, case),
        &request(&fixture.snapshot, &fixture.source, case, &limits()),
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        result.document(),
        limits().ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    assert_eq!(result.document().files.len(), 1);
    assert_eq!(result.document().files[0].language, "svelte");
    assert!(
        result
            .document()
            .entities
            .iter()
            .all(|entity| entity.language != "html")
    );
    for site in &result.document().occurrences {
        let span = site.source.span();
        assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
        assert_eq!(
            site.syntactic_text_hash,
            content_hash(
                &source.as_bytes()[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()]
            )
        );
        assert!(
            !(site.syntax_kind.starts_with("svelte.")
                && matches!(
                    site.role,
                    OccurrenceRole::Reference | OccurrenceRole::CallSite
                ))
        );
    }
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "svelte-component-runtime-and-template-binding-unavailable")
    );
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
    result
}

fn written(result: &AnalysisOutput, name: &str, language: &str, kind: EntityKind) -> SymbolId {
    let matches: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.canonical_name == name && entity.language == language && entity.kind == kind
        })
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "one written {language} {kind:?} {name}: {:#?}",
        result.document().entities
    );
    let entity = matches[0];
    assert_eq!(
        result
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition
                && site.target == OccurrenceTarget::Resolved { symbol: entity.id })
            .count(),
        1
    );
    entity.id
}

#[test]
fn written_markup_uses_svelte_names_and_never_component_binding_targets() {
    let source = include_str!("../fixtures/svelte/primitives.svelte");
    let result = output(source);
    for (name, kind) in [
        ("main", EntityKind::MarkupElement),
        ("Panel", EntityKind::MarkupElement),
        ("class", EntityKind::MarkupAttribute),
        ("title", EntityKind::MarkupAttribute),
    ] {
        written(&result, name, "svelte", kind);
    }
    assert_eq!(
        result
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
            .count(),
        4
    );
    assert!(
        result
            .document()
            .relations
            .iter()
            .all(|edge| edge.predicate != RelationPredicate::Calls
                && edge.predicate != RelationPredicate::RefersTo)
    );
}

#[test]
fn default_script_typescript_script_and_css_keep_distinct_source_modules() {
    let source = "<script context='module'>function choose(value) { return value; }</script><script lang='ts'>function choose(value: string) { return value; }</script><style>.card { color: red; }</style><Panel />";
    let result = output(source);
    let js = written(&result, "choose", "javascript", EntityKind::Function);
    let ts = written(&result, "choose", "typescript", EntityKind::Function);
    written(&result, ".card", "css", EntityKind::StyleRule);
    written(&result, "Panel", "svelte", EntityKind::MarkupElement);
    assert_ne!(js, ts);
    let modules: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Module && entity.language != "svelte")
        .collect();
    assert_eq!(modules.len(), 3);
    for module in modules {
        let span = module.evidence.source.as_ref().unwrap().span();
        let body = &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        assert!(!body.contains("<script") && !body.contains("<style") && !body.contains("</"));
    }
    assert!(
        !result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "svelte-embedded-language-routing-unavailable")
    );
}

#[test]
fn identical_module_and_instance_bodies_do_not_alias_written_function_owners() {
    let body = "function choose(value) { return value; }";
    let source = format!("<script context='module'>{body}</script><script>{body}</script>");
    let result = output(&source);
    let functions: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "choose")
        .collect();
    assert_eq!(functions.len(), 2);
    assert!(
        functions
            .iter()
            .all(|entity| entity.language == "javascript")
    );
    assert_ne!(functions[0].id, functions[1].id);
    assert_ne!(functions[0].container, functions[1].container);
    for function in functions {
        let span = function.evidence.source.as_ref().unwrap().span();
        assert_eq!(
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            body
        );
    }
}

#[test]
fn stat_panel_and_editor_obligation_shapes_keep_typescript_without_template_targets() {
    let source = "<script lang='ts'>export let title: string; export let flex = 1; function openInEditor() { fetch('./__open-in-editor?file=src/main.svelte'); }</script><div class='stat-panel' style='--flex: {flex}'><h3>{title}</h3><slot /></div><button on:click={openInEditor}>edit</button><style>.stat-panel { display: flex; }</style>";
    let result = output(source);
    written(&result, "title", "typescript", EntityKind::Variable);
    written(&result, "flex", "typescript", EntityKind::Variable);
    written(&result, "openInEditor", "typescript", EntityKind::Function);
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "svelte-template-expression-and-lexical-binding-unavailable")
    );
    assert!(!result.document().occurrences.iter().any(
        |site| site.syntax_kind.starts_with("svelte.")
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
            && site.role != OccurrenceRole::Definition
            && site.role != OccurrenceRole::Documentation
            && site.role != OccurrenceRole::StringEvidence
    ));
}

#[test]
fn unsupported_dynamic_preprocessed_and_nested_bodies_keep_exact_gaps() {
    for source in [
        "<script lang={kind}>function hidden() {}</script>",
        "<script lang='ts' lang='js'>function hidden() {}</script>",
        "<script type='application/json'>function hidden() {}</script>",
        "<script src='remote.js'>function hidden() {}</script>",
        "<script {...props}>function hidden() {}</script>",
        "<script lang='t&#115;'>function hidden() {}</script>",
        "<div><script>function hidden() {}</script></div>",
        "<style lang='scss'>.hidden { color: red; }</style>",
    ] {
        let result = output(source);
        assert!(
            !result
                .document()
                .entities
                .iter()
                .any(|entity| matches!(entity.canonical_name.as_str(), "hidden" | ".hidden")),
            "{source}"
        );
        let gaps: Vec<_> = result
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "svelte-embedded-language-routing-unavailable")
            .collect();
        assert_eq!(gaps.len(), 1, "{source}");
        let span = gaps[0].source.span();
        let body = &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        assert!(body.starts_with("function hidden") || body.starts_with(".hidden"));
        assert!(!body.contains('<'));
    }
}

#[test]
fn tolerant_tsx_does_not_donate_default_js_or_css_declarations() {
    for body in [
        "function hidden(value: string) { return value; }",
        "const hidden = <Panel />;",
        "import type { hidden } from './api';",
    ] {
        let source = format!("<script>{body}</script>");
        let result = output(&source);
        assert!(
            !result
                .document()
                .entities
                .iter()
                .any(|entity| entity.canonical_name == "hidden")
        );
        assert!(
            result
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "svelte-default-javascript-native-subset-unavailable")
        );
    }
    let typed =
        output("<script lang='ts'>function visible(value: string) { return value; }</script>");
    written(&typed, "visible", "typescript", EntityKind::Function);
    let style = output("<style>function hidden( {</style>");
    assert!(
        !style
            .document()
            .entities
            .iter()
            .any(|entity| entity.language == "javascript" || entity.language == "typescript")
    );
    assert!(
        style
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "svelte-embedded-parse-error")
    );
}

#[test]
fn template_raw_text_never_becomes_a_javascript_source_frame() {
    let result = output(
        "{#each items as item}<Panel value={item} />{/each}{(() => { function phantom() {} return phantom(); })()}",
    );
    written(&result, "Panel", "svelte", EntityKind::MarkupElement);
    assert!(
        result
            .document()
            .entities
            .iter()
            .all(|entity| entity.language == "svelte")
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| matches!(entity.canonical_name.as_str(), "phantom" | "item"))
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "svelte-template-expression-and-lexical-binding-unavailable")
    );
}

#[test]
fn explicit_included_svelte_fragment_keeps_markup_without_top_level_script_authority() {
    let source = "<main></main>\n<script>function hidden() {}</script>\n";
    let provider = Arc::new(provider());
    let fixture = Fixture::new(CASE, source.as_bytes());
    let budget = limits();
    let start = source.find("<script>").unwrap();
    let end = source.find("</script>").unwrap() + "</script>".len();
    let span = SourceSpan::new(fixture.source.span().file(), start as u64, end as u64).unwrap();
    let input = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(CASE),
        EncodingId::utf8(),
        vec![IncludedRange::new(span, language(CASE))],
        AnalysisTier::TierD,
        build_context(),
        &budget,
    )
    .unwrap()
    .with_generated_status(CASE.generated);
    let result = analyze(
        &analyzer(&provider, CASE),
        &input,
        &ExtensionSupport::default(),
    );
    validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.language == "javascript" || entity.language == "typescript")
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "svelte-embedded-language-routing-unavailable")
    );
}

#[test]
fn child_range_limit_retains_host_and_each_unparsed_physical_body() {
    let source = "<script>function first() {}</script><script lang='ts'>function last() {}</script><style>.card { color: red; }</style>";
    for ranges in [0, 1, 2] {
        let provider = Arc::new(provider());
        let fixture = Fixture::new(CASE, source.as_bytes());
        let base = limits();
        let budget = AnalysisLimits::new(
            base.max_source_bytes(),
            base.max_syntax_nodes(),
            base.max_syntax_depth(),
            ranges,
            base.max_reported_memory_bytes(),
            base.syntax_stream().clone(),
            base.ir_stream().clone(),
            base.ir().clone(),
        )
        .unwrap();
        let result = analyze(
            &analyzer(&provider, CASE),
            &request(&fixture.snapshot, &fixture.source, CASE, &budget),
            &ExtensionSupport::default(),
        );
        let gaps: Vec<_> = result
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "svelte-embedded-analysis-limit")
            .collect();
        assert_eq!(gaps.len(), 3 - ranges);
        assert_eq!(
            result
                .document()
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Function)
                .count(),
            ranges.min(2)
        );
        for gap in gaps {
            assert_eq!(gap.reason, SkippedRegionReason::ResourceLimit);
        }
        assert!(result.report().resources().syntax_nodes() <= budget.max_syntax_nodes());
    }
}

#[test]
fn encoded_child_definitions_keep_original_bom_crlf_and_surrogate_boundaries() {
    let text = "<!-- λ😀 -->\r\n<script lang='ts'>\r\nfunction choose(value: string) { return value; }\r\n</script><style>.card { color: red; }</style>";
    for encoding in ["utf-8", "utf-16le", "utf-16be"] {
        let mut raw = match encoding {
            "utf-8" => vec![0xef, 0xbb, 0xbf],
            "utf-16le" => vec![0xff, 0xfe],
            _ => vec![0xfe, 0xff],
        };
        if encoding == "utf-8" {
            raw.extend_from_slice(text.as_bytes());
        } else {
            for unit in text.encode_utf16() {
                raw.extend_from_slice(&if encoding == "utf-16le" {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
        }
        let physical = |offset: usize| {
            if encoding == "utf-8" {
                3 + offset
            } else {
                2 + 2 * text[..offset].encode_utf16().count()
            }
        };
        let provider = Arc::new(provider());
        let fixture = Fixture::new(CASE, &raw);
        let budget = limits();
        let input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(CASE),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(CASE.generated);
        let result = analyze(
            &analyzer(&provider, CASE),
            &input,
            &ExtensionSupport::default(),
        );
        validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        let target = written(&result, "choose", "typescript", EntityKind::Function);
        let name = text.find("choose(").unwrap();
        let definition = result
            .document()
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == OccurrenceTarget::Resolved { symbol: target }
            })
            .unwrap();
        assert_eq!(definition.source.span().start_byte(), physical(name) as u64);
        assert_eq!(
            definition.source.span().end_byte(),
            physical(name + 6) as u64
        );
        assert_eq!(definition.source.content_hash(), content_hash(&raw));
        assert_eq!(definition.syntactic_text_hash, content_hash(b"choose"));
        let module = result
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Module && entity.language == "svelte")
            .unwrap();
        assert_eq!(
            module.evidence.source.as_ref().unwrap().span().start_byte(),
            0
        );
        assert_eq!(
            module.evidence.source.as_ref().unwrap().span().end_byte(),
            raw.len() as u64
        );
    }
}

#[test]
fn embedded_identity_floor_replays_all_written_child_definitions() {
    let source = "<script>function first() {}</script><script lang='ts'>function last() {}</script><style>.card { color: red; }</style><Panel />";
    let provider = Arc::new(provider());
    let fixture = Fixture::new(CASE, source.as_bytes());
    let initial = limits();
    let demand = provider
        .required_syntax_fact_count(
            &request(&fixture.snapshot, &fixture.source, CASE, &initial).to_parse_request(),
            &deadline(),
        )
        .unwrap();
    let budget = limits_with_syntax_records(demand);
    let input = request(&fixture.snapshot, &fixture.source, CASE, &budget);
    let analyzer = analyzer(&provider, CASE);
    let (fresh, artifact) = analyzer
        .analyze_and_capture(
            &input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        demand
    );
    let replay = analyzer
        .analyze_from_artifact(
            &input,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    written(&replay, "first", "javascript", EntityKind::Function);
    written(&replay, "last", "typescript", EntityKind::Function);
    written(&replay, ".card", "css", EntityKind::StyleRule);
    written(&replay, "Panel", "svelte", EntityKind::MarkupElement);
}

#[test]
fn markdown_svelte_examples_keep_markup_and_explicit_unparsed_script_bodies() {
    const MARKDOWN: LanguageCase = LanguageCase {
        name: "markdown",
        path: "docs/svelte.md",
        frontend: "tree-sitter-md-0.5.3",
        ..CASE
    };
    let source = "# Example\n\n~~~svelte\n<script lang='ts'>function hidden() {}</script><Panel value={hidden} />\n~~~\n";
    let provider = Arc::new(provider());
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let result = analyze(
        &analyzer(&provider, MARKDOWN),
        &request(&fixture.snapshot, &fixture.source, MARKDOWN, &limits()),
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        result.document(),
        limits().ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    written(&result, "Panel", "svelte", EntityKind::MarkupElement);
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.language == "javascript"
                || entity.language == "typescript"
                || entity.canonical_name == "hidden")
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "svelte-embedded-language-routing-unavailable")
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "svelte-template-expression-and-lexical-binding-unavailable")
    );
    for gap in &result.document().skipped_regions {
        assert_eq!(gap.source.content_hash(), content_hash(source.as_bytes()));
    }
}

#[test]
#[ignore = "requires the pinned original095 and registered202 physical source snapshots"]
fn original_stat_panel_and_registered_editor_sources_keep_written_typescript_definitions() {
    let root = std::env::var_os("ROOTLIGHT_TESTING_CORPUS")
        .map(std::path::PathBuf::from)
        .expect("explicit testing corpus root is required");
    for (path, source_path, bytes, names) in [
        (
            "95_Svelte_neohtop/src/lib/components/stats/StatPanel.svelte",
            "src/lib/components/stats/StatPanel.svelte",
            620,
            vec![
                ("title", EntityKind::Variable),
                ("flex", EntityKind::Variable),
            ],
        ),
        (
            "202_Svelte_svelte/playgrounds/sandbox/scripts/main.template.svelte",
            "playgrounds/sandbox/scripts/main.template.svelte",
            211,
            vec![("openInEditor", EntityKind::Function)],
        ),
    ] {
        let raw = std::fs::read(root.join(path)).unwrap();
        assert_eq!(raw.len(), bytes, "{path}");
        let text = std::str::from_utf8(&raw).unwrap();
        assert!(text.contains("<script lang=\"ts\">"), "{path}");
        let result = output_at(source_path, text);
        for (name, kind) in names {
            let target = written(&result, name, "typescript", kind);
            let definition = result
                .document()
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.target == OccurrenceTarget::Resolved { symbol: target }
                })
                .unwrap();
            let span = definition.source.span();
            assert_eq!(
                &raw[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
                name.as_bytes()
            );
        }
    }
}
