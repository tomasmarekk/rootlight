//! Source markup contracts through the real parser, lowering and validated IR.
//! Repeated occurrences must retain ownership without claiming browser DOM or
//! browser semantics from successful host or embedded syntax extraction.

use super::*;

pub(super) const HTML: LanguageCase = LanguageCase {
    name: "html",
    path: "src/view.html",
    frontend: "tree-sitter-html-0.23.2",
    source: "<main><item key='one' key='two'><item disabled /></item><item key='three'>text</item></main>",
    generated: false,
    body_before: "text",
    body_after: "changed text",
};

fn output(source: &str) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let fixture = Fixture::new(HTML, source.as_bytes());
    let budget = limits();
    let result = analyze(
        &analyzer(&provider, HTML),
        &request(&fixture.snapshot, &fixture.source, HTML, &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    result
}

#[test]
fn vue_filter_names_keep_native_and_template_source_spans() {
    let source = concat!(
        "<main><div v-show='ready'>é {{ record.message | truncate | capitalize }}</div>",
        "<p>{{ ordinary | unrelated }}</p>",
        "<section v-cloak><p V-PRE>{{ value | escaped }}</p>",
        "<p>{{ value || choice }}</p><p>{{ value | unsupported(3) }}</p>",
        "<p title='{{ value | attribute }}'>{{ value }}</p></section>",
        "<script type='text/x-template' id='grid'>",
        "<ul><li v-for='row in rows'>{{ row.value | compact }}</li></ul></script></main>",
    );
    let result = output(source);
    let document = result.document();
    let actual = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "html.vue_filter_name.reference")
        .map(|site| {
            assert_eq!(site.role, OccurrenceRole::Reference);
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            let owner = document
                .entities
                .iter()
                .find(|owner| Some(owner.id) == site.enclosing)
                .unwrap();
            assert_eq!(owner.kind, EntityKind::MarkupElement);
            let span = site.source.span();
            let start = usize::try_from(span.start_byte()).unwrap();
            let end = usize::try_from(span.end_byte()).unwrap();
            (&source[start..end], start, owner.canonical_name.as_str())
        })
        .collect::<std::collections::BTreeSet<_>>();
    let expected = [
        ("truncate", "div"),
        ("capitalize", "div"),
        ("compact", "li"),
    ]
    .into_iter()
    .map(|(name, owner)| (name, source.find(name).unwrap(), owner))
    .collect();
    assert_eq!(actual, expected);
}

#[test]
fn html_embedded_languages_keep_host_source_and_distinct_owners() {
    let source = "<main>é\r\n<script>function greet(name) { return name; } greet('a');</script><style>.card { color: red }</style><script>function greet(name) { return name + '!'; }</script></main>";
    let result = output(source);
    let document = result.document();
    let functions: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "greet")
        .collect();
    assert_eq!(functions.len(), 2, "{:#?}", document.entities);
    assert_ne!(functions[0].id, functions[1].id);
    assert!(
        functions
            .iter()
            .all(|entity| entity.language == "javascript")
    );
    assert!(
        document
            .entities
            .iter()
            .any(|entity| entity.language == "css" && entity.canonical_name == ".card")
    );
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "html-embedded-analysis-unavailable")
    );
    assert_eq!(document.files.len(), 1);
    assert_eq!(document.files[0].language, "html");
    for entity in functions {
        let span = entity.evidence.source.as_ref().unwrap().span();
        let text = &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        assert!(text.starts_with("function greet("), "{text}");
        assert_eq!(
            entity.evidence.source.as_ref().unwrap().content_hash(),
            content_hash(source.as_bytes())
        );
    }
}

#[test]
fn html_empty_embedded_bodies_preserve_nonempty_siblings() {
    for source in [
        "<script></script><script>function kept() {}</script><style></style><style>.kept {color:red}</style>",
        "<script src='external.js'></script><script id='loader'></script><script>function kept() {}</script><style>.kept {color:red}</style>",
    ] {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, HTML);
        let fixture = Fixture::new(HTML, source.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, HTML, &budget);
        let demand = provider
            .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
            .unwrap();
        let artifact = analyzer.prepare_artifact(&initial, &deadline()).unwrap();
        assert_eq!(
            demand,
            artifact.required_syntax_fact_count(&deadline()).unwrap()
        );
        let result = analyzer
            .analyze_from_artifact(
                &initial,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        for (name, language) in [("kept", "javascript"), (".kept", "css")] {
            let entities: Vec<_> = result
                .document()
                .entities
                .iter()
                .filter(|entity| entity.canonical_name == name && entity.language == language)
                .collect();
            assert_eq!(entities.len(), 1, "{source}");
            let reference = entities[0].evidence.source.as_ref().unwrap();
            assert_eq!(reference.content_hash(), content_hash(source.as_bytes()));
            assert_eq!(reference.generation(), fixture.source.generation());
            assert!(reference.span().start_byte() < reference.span().end_byte());
        }
        assert_eq!(result.document().files.len(), 1);
        assert_eq!(result.document().files[0].language, "html");
    }
}

#[test]
fn html_embedded_routing_uses_host_attributes_not_body_heuristics() {
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, HTML);
    let budget = limits();
    for (attributes, supported) in [
        ("", true),
        (" type", true),
        (" TYPE='MoDuLe'", true),
        (" type=text/javascript", true),
        (" type='APPLICATION/ECMASCRIPT'", true),
        (" language=JavaScript", true),
        (" type='' language=vbscript", true),
        (" language=vbscript", false),
        (" src=external.js", false),
        (" type=application/json", false),
        (" type=importmap", false),
        (" type=text/typescript", false),
        (" type='text/javascript; charset=utf-8'", false),
        (" type='module ' ", true),
        (" type='\ttext/javascript\r\n'", true),
        (" type=' ' ", false),
        (" type='\u{000b}module'", false),
        (" language=javascript1.3", true),
        (" type='text/java&#115;cript'", false),
        (" type='text/javascript' type='application/json'", false),
    ] {
        let source = format!(
            "<!-- <script>function hidden() {{}}</script> --><script{attributes}>function visible() {{}}</script>"
        );
        let fixture = Fixture::new(HTML, source.as_bytes());
        let result = analyze(
            &analyzer,
            &request(&fixture.snapshot, &fixture.source, HTML, &budget),
            &ExtensionSupport::default(),
        );
        assert_eq!(result.document().entities.iter().any(|entity| entity.language == "javascript" && entity.canonical_name == "visible"), supported, "{attributes}");
        assert!(
            !result
                .document()
                .entities
                .iter()
                .any(|entity| entity.canonical_name == "hidden")
        );
        assert_eq!(
            result
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "html-embedded-analysis-unavailable"),
            !supported,
            "{attributes}"
        );
    }
    for source in [
        "<svg><script>function hidden() {}</script></svg>",
        "<noscript><script>function hidden() {}</script></noscript>",
        "<style type='text/scss'>.hidden { color: red; }</style>",
    ] {
        let fixture = Fixture::new(HTML, source.as_bytes());
        let result = analyze(
            &analyzer,
            &request(&fixture.snapshot, &fixture.source, HTML, &budget),
            &ExtensionSupport::default(),
        );
        assert!(
            result
                .document()
                .entities
                .iter()
                .all(|entity| entity.language == "html")
        );
    }
}

#[test]
fn html_embedded_preflight_and_replay_retain_complete_declarations() {
    let source = "<script>function first(value) { return value; }</script><style>.item { color: red; }</style><script>function last(value) { return value; }</script><script type='text/x-template'><panel key='markup'>text</panel></script>";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, HTML);
    let fixture = Fixture::new(HTML, source.as_bytes());
    let budget = limits();
    let initial_request = request(&fixture.snapshot, &fixture.source, HTML, &budget);
    let demand = provider
        .required_syntax_fact_count(&initial_request.to_parse_request(), &deadline())
        .unwrap();
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &initial_request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        demand,
        artifact.required_syntax_fact_count(&deadline()).unwrap()
    );
    let bounded = limits_with_syntax_records(demand);
    let changed = fixture.next_generation();
    let next_request = request(&changed.snapshot, &changed.source, HTML, &bounded);
    let (fresh, artifact) = analyzer
        .analyze_and_capture(
            &next_request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let replay = analyzer
        .analyze_from_artifact(
            &next_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    let identities = |document: &rootlight_ir::NormalizedIrDocument| {
        document
            .entities
            .iter()
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(identities(first.document()), identities(replay.document()));
    assert!(
        replay
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "last")
    );
    for entity in &replay.document().entities {
        assert_eq!(
            entity.evidence.source.as_ref().unwrap().generation(),
            changed.source.generation()
        );
    }
    let edited_source = format!(
        "é\r\n{}",
        source
            .replace("return value;", "return value + '!';")
            .replace("color: red", "color: blue")
    );
    let edited = fixture.rewrite(edited_source.as_bytes());
    let next = analyze(
        &analyzer,
        &request(&edited.snapshot, &edited.source, HTML, &budget),
        &ExtensionSupport::default(),
    );
    assert_eq!(identities(first.document()), identities(next.document()));
    for entity in &next.document().entities {
        let reference = entity.evidence.source.as_ref().unwrap();
        assert_eq!(reference.generation(), edited.source.generation());
        assert_eq!(
            reference.content_hash(),
            content_hash(edited_source.as_bytes())
        );
    }
}

#[test]
fn html_embedded_limits_are_shared_and_leave_source_scoped_gaps() {
    let source = "<script>function first() {}</script><script>function last() {}</script><style>.item { color:red; }</style>";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, HTML);
    let fixture = Fixture::new(HTML, source.as_bytes());
    let base = limits();
    for ranges in [0, 1, 2] {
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
            &analyzer,
            &request(&fixture.snapshot, &fixture.source, HTML, &budget),
            &ExtensionSupport::default(),
        );
        let gaps: Vec<_> = result
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "html-embedded-resource-limit")
            .collect();
        assert_eq!(gaps.len(), 3 - ranges);
        assert_eq!(
            result
                .document()
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Function)
                .count(),
            ranges
        );
        assert!(result.report().resources().syntax_nodes() <= budget.max_syntax_nodes());
        for gap in gaps {
            let span = gap.source.span();
            let text = &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()];
            assert!(!text.contains("<script>"));
        }
    }
    let host_only = AnalysisLimits::new(
        base.max_source_bytes(),
        base.max_syntax_nodes(),
        base.max_syntax_depth(),
        0,
        base.max_reported_memory_bytes(),
        base.syntax_stream().clone(),
        base.ir_stream().clone(),
        base.ir().clone(),
    )
    .unwrap();
    let host = analyze(
        &analyzer,
        &request(&fixture.snapshot, &fixture.source, HTML, &host_only),
        &ExtensionSupport::default(),
    );
    let budget = AnalysisLimits::new(
        base.max_source_bytes(),
        host.report().resources().syntax_nodes(),
        base.max_syntax_depth(),
        32,
        base.max_reported_memory_bytes(),
        base.syntax_stream().clone(),
        base.ir_stream().clone(),
        base.ir().clone(),
    )
    .unwrap();
    let exhausted = analyze(
        &analyzer,
        &request(&fixture.snapshot, &fixture.source, HTML, &budget),
        &ExtensionSupport::default(),
    );
    assert_eq!(
        exhausted.report().resources().syntax_nodes(),
        budget.max_syntax_nodes()
    );
    assert_eq!(
        exhausted
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "html-embedded-resource-limit")
            .count(),
        3
    );
}

#[test]
fn html_embedded_parse_errors_do_not_join_bodies_or_hide_later_valid_code() {
    let source = "<script>function split(</script><script>) {}</script><script>function complete() {}</script>";
    let result = output(source);
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "split")
    );
    assert!(
        result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "complete")
    );
    assert_eq!(
        result
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "html-embedded-parse-error")
            .count(),
        2
    );
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
}

#[test]
fn html_native_preserves_every_source_element_attribute_and_owner() {
    let result = output(HTML.source);
    let document = result.document();
    assert!(
        document.diagnostics.is_empty(),
        "{:?}",
        document.diagnostics
    );
    assert_eq!(document.version, rootlight_ir::NormalizedIrVersion::V1_3);
    assert_eq!(document.entities.len(), 9, "{:?}", document.entities);
    assert_eq!(
        document
            .entities
            .iter()
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
            .len(),
        9
    );
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::MarkupElement)
            .count(),
        4
    );
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::MarkupAttribute)
            .count(),
        4
    );
    for entity in document
        .entities
        .iter()
        .filter(|entity| entity.kind != EntityKind::Module)
    {
        let definitions: Vec<_> = document
            .occurrences
            .iter()
            .filter(|occurrence| {
                occurrence.role == OccurrenceRole::Definition
                    && occurrence.target == OccurrenceTarget::Resolved { symbol: entity.id }
            })
            .collect();
        assert_eq!(definitions.len(), 1);
        let span = definitions[0].source.span();
        let name = &HTML.source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        assert_eq!(name, entity.canonical_name);
        assert_eq!(
            definitions[0].syntactic_text_hash,
            content_hash(name.as_bytes())
        );
        let owner = document
            .relations
            .iter()
            .find(|relation| {
                relation.predicate == RelationPredicate::Contains
                    && relation.object == RelationEndpoint::Entity(entity.id)
            })
            .unwrap();
        let RelationEndpoint::Entity(symbol) = owner.subject else {
            panic!("markup has an entity owner")
        };
        let parent = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        let parent_span = parent.evidence.source.as_ref().unwrap().span();
        let child_span = entity.evidence.source.as_ref().unwrap().span();
        assert!(parent_span.start_byte() <= child_span.start_byte());
        assert!(parent_span.end_byte() >= child_span.end_byte());
        if entity.kind == EntityKind::MarkupAttribute {
            assert_eq!(parent.kind, EntityKind::MarkupElement);
        }
    }
    let entity_at = |kind, start, end| {
        let found: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == kind
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        source.span().start_byte() == start && source.span().end_byte() == end
                    })
            })
            .collect();
        assert_eq!(found.len(), 1);
        found[0]
    };
    let module = entity_at(EntityKind::Module, 0, 92);
    let main = entity_at(EntityKind::MarkupElement, 0, 92);
    let first = entity_at(EntityKind::MarkupElement, 6, 56);
    let nested = entity_at(EntityKind::MarkupElement, 32, 49);
    let second = entity_at(EntityKind::MarkupElement, 56, 85);
    let contains = [
        (RelationEndpoint::File(document.files[0].id), module),
        (RelationEndpoint::Entity(module.id), main),
        (RelationEndpoint::Entity(main.id), first),
        (RelationEndpoint::Entity(first.id), nested),
        (RelationEndpoint::Entity(main.id), second),
        (
            RelationEndpoint::Entity(first.id),
            entity_at(EntityKind::MarkupAttribute, 12, 21),
        ),
        (
            RelationEndpoint::Entity(first.id),
            entity_at(EntityKind::MarkupAttribute, 22, 31),
        ),
        (
            RelationEndpoint::Entity(nested.id),
            entity_at(EntityKind::MarkupAttribute, 38, 46),
        ),
        (
            RelationEndpoint::Entity(second.id),
            entity_at(EntityKind::MarkupAttribute, 62, 73),
        ),
    ];
    for (parent, child) in contains {
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == parent
                    && edge.object == RelationEndpoint::Entity(child.id)
                    && edge.evidence.source.as_ref() == child.evidence.source.as_ref())
                .count(),
            1
        );
    }
    for (start, end, target) in [(51, 55, first), (80, 84, second), (87, 91, main)] {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.syntax_kind == "html.closing_tag.reference"
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .collect();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: target.id }
        );
        assert_eq!(site.enclosing, Some(target.id));
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.object == RelationEndpoint::Entity(target.id)
                    && edge.evidence.source.as_ref() == Some(&site.source))
                .count(),
            1
        );
    }
    assert_eq!(
        document.relations.len(),
        12,
        "the exact nine Contains and three RefersTo records exhaust the relation set"
    );
    assert_eq!(document.skipped_regions.len(), 1);
    assert_eq!(
        document.skipped_regions[0].detail,
        "html-dom-semantics-unavailable"
    );
    assert_eq!(document.skipped_regions[0].domain, FactDomain::Relations);
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
}

#[test]
fn html_native_body_value_and_trivia_edits_keep_occurrence_identities() {
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, HTML);
    let fixture = Fixture::new(HTML, HTML.source.as_bytes());
    let budget = limits();
    let first = analyze(
        &analyzer,
        &request(&fixture.snapshot, &fixture.source, HTML, &budget),
        &ExtensionSupport::default(),
    );
    let edited = HTML
        .source
        .replace("text", "changed text")
        .replace("'one'", "\"updated\"")
        .replace("<item ", "<item  ");
    let changed = fixture.rewrite(edited.as_bytes());
    let next = analyze(
        &analyzer,
        &request(&changed.snapshot, &changed.source, HTML, &budget),
        &ExtensionSupport::default(),
    );
    assert_eq!(markup_ids(first.document()), markup_ids(next.document()));
    for entity in &next.document().entities {
        assert_eq!(
            entity.evidence.source.as_ref().unwrap().generation(),
            changed.source.generation()
        );
    }
}

#[test]
fn html_native_source_spelling_void_and_implicit_elements_are_not_dom_bindings() {
    let source = "<MAIN><p title='a'>one<p title='b'>two<img src=x /><x-é data-[x]='y' @click='go'/><svg viewBox='0 0 1 1'><linearGradient /></svg></MAIN>";
    let result = output(source);
    let document = result.document();
    assert!(
        document.diagnostics.is_empty(),
        "{:?}",
        document.diagnostics
    );
    for (name, count) in [
        ("MAIN", 1),
        ("p", 2),
        ("title", 2),
        ("img", 1),
        ("x-é", 1),
        ("data-[x]", 1),
        ("@click", 1),
        ("viewBox", 1),
        ("linearGradient", 1),
    ] {
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.canonical_name == name)
                .count(),
            count,
            "{name}: {:?}",
            document.entities
        );
    }
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "html-dom-semantics-unavailable")
    );
}

#[test]
fn html_native_unsupported_embedded_gaps_survive_required_capture_and_replay() {
    let source = "<main><script type='application/x-template'>const value = '<item>'; </script><style type='text/scss'>.item { color: red }</style><item /></main>";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, HTML);
    let fixture = Fixture::new(HTML, source.as_bytes());
    let budget = limits();
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &request(&fixture.snapshot, &fixture.source, HTML, &budget),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let gaps: Vec<_> = first
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "html-embedded-analysis-unavailable")
        .collect();
    assert_eq!(gaps.len(), 2);
    let bodies: BTreeSet<_> = gaps
        .iter()
        .map(|gap| {
            let span = gap.source.span();
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()]
        })
        .collect();
    assert_eq!(
        bodies,
        BTreeSet::from(["const value = '<item>'; ", ".item { color: red }"])
    );
    assert!(
        !first
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "value")
    );
    let changed = fixture.next_generation();
    let bounded =
        limits_with_syntax_records(artifact.required_syntax_fact_count(&deadline()).unwrap());
    let (fresh, retained) = analyzer
        .analyze_and_capture(
            &request(&changed.snapshot, &changed.source, HTML, &bounded),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let replay = analyzer
        .analyze_from_artifact(
            &request(&changed.snapshot, &changed.source, HTML, &bounded),
            &retained,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    assert_eq!(markup_ids(first.document()), markup_ids(replay.document()));
    for gap in gaps {
        assert!(
            replay
                .document()
                .skipped_regions
                .iter()
                .any(|next| next.detail == gap.detail
                    && next.source.span() == gap.source.span()
                    && next.source.generation() == changed.source.generation())
        );
    }
}

fn markup_ids(document: &rootlight_ir::NormalizedIrDocument) -> BTreeSet<SymbolId> {
    document
        .entities
        .iter()
        .filter(|entity| entity.language == "html")
        .map(|entity| entity.id)
        .collect()
}

#[test]
fn html_native_script_escapes_keep_exact_embedded_coverage() {
    let body = "<!--<ScRiPt>one\0</script><fake key='literal'>two</fake>-->";
    let source = format!("<main><script>{body}</script><p>safe</p></main>");
    let result = output(&source);
    let document = result.document();
    assert!(
        document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-error-recovery")
    );
    assert_eq!(markup_ids(document).len(), 4);
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::MarkupElement)
            .map(|entity| entity.canonical_name.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["main", "script", "p"])
    );
    let gaps: Vec<_> = document
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "html-embedded-parse-error")
        .collect();
    assert_eq!(gaps.len(), 1);
    let span = gaps[0].source.span();
    assert_eq!(
        &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()],
        body
    );
    assert_eq!(gaps[0].domain, FactDomain::Entities);
    let altered = source.replace("one", "changed source body");
    assert_eq!(
        markup_ids(document),
        markup_ids(output(&altered).document())
    );
}

#[test]
fn html_native_text_modes_do_not_define_literal_markup() {
    for tag in ["title", "textarea", "xmp", "iframe", "noembed", "noframes"] {
        let body =
            format!("\n<fake id='not-an-attribute'>literal</fake><!-- text -->&amp;</{tag}X>");
        let source = format!("<{tag} id='owner'>{body}</{tag}><p>outside</p>");
        let result = output(&source);
        let document = result.document();
        assert!(
            document.diagnostics.is_empty(),
            "{tag}: {:?}",
            document.diagnostics
        );
        assert_eq!(document.entities.len(), 4, "{tag}: {:?}", document.entities);
        for name in [tag, "id", "p"] {
            assert_eq!(
                document
                    .entities
                    .iter()
                    .filter(|entity| entity.canonical_name == name)
                    .count(),
                1,
                "{tag}: {name}"
            );
        }
        assert!(
            document.occurrences.iter().any(|occurrence| {
                let span = occurrence.source.span();
                occurrence.role == OccurrenceRole::StringEvidence
                    && occurrence.syntactic_text_hash == content_hash(body.as_bytes())
                    && source[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()]
                        == body
            }),
            "{tag}: literal source must remain retrievable"
        );
        assert_eq!(
            document.skipped_regions.len(),
            1,
            "{tag}: {:?}",
            document.skipped_regions
        );
        assert_eq!(
            document.skipped_regions[0].detail,
            "html-dom-semantics-unavailable"
        );
    }
}

#[test]
fn html_native_plaintext_keeps_the_complete_remainder_as_source_text() {
    let body = "one\0<fake key='text'>two</fake></plaintext><p>still text</p>";
    let source = format!("<plaintext>{body}");
    let result = output(&source);
    let document = result.document();
    assert!(document.diagnostics.is_empty());
    assert_eq!(document.entities.len(), 2);
    let element = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::MarkupElement)
        .unwrap();
    assert_eq!(element.canonical_name, "plaintext");
    assert_eq!(
        element.evidence.source.as_ref().unwrap().span().end_byte(),
        u64::try_from(source.len()).unwrap()
    );
    assert!(document.occurrences.iter().any(|occurrence| occurrence.role
        == OccurrenceRole::StringEvidence
        && occurrence.syntactic_text_hash == content_hash(body.as_bytes())));
}

#[test]
fn html_native_context_uncertainty_survives_required_capture_replay() {
    let source = "<main><svg><title><b>markup</b></title></svg><math><mi>x</mi></math><noscript><b>conditional</b></noscript><p>safe</p></main>";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, HTML);
    let fixture = Fixture::new(HTML, source.as_bytes());
    let budget = limits();
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &request(&fixture.snapshot, &fixture.source, HTML, &budget),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let expected = [
        (
            "html-foreign-context-unavailable",
            "<svg><title><b>markup</b></title></svg>",
        ),
        (
            "html-foreign-context-unavailable",
            "<math><mi>x</mi></math>",
        ),
        (
            "html-scripting-mode-unavailable",
            "<noscript><b>conditional</b></noscript>",
        ),
    ];
    for (detail, text) in expected {
        assert!(
            first.document().skipped_regions.iter().any(|gap| {
                let span = gap.source.span();
                gap.domain == FactDomain::Entities
                    && gap.detail == detail
                    && &source[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()]
                        == text
            }),
            "{detail}: {:?}",
            first.document().skipped_regions
        );
    }
    let changed = fixture.next_generation();
    let bounded =
        limits_with_syntax_records(artifact.required_syntax_fact_count(&deadline()).unwrap());
    let (fresh, retained) = analyzer
        .analyze_and_capture(
            &request(&changed.snapshot, &changed.source, HTML, &bounded),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let replay = analyzer
        .analyze_from_artifact(
            &request(&changed.snapshot, &changed.source, HTML, &bounded),
            &retained,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(markup_ids(first.document()), markup_ids(replay.document()));
    for gap in &first.document().skipped_regions {
        assert!(
            replay
                .document()
                .skipped_regions
                .iter()
                .any(|next| next.detail == gap.detail
                    && next.source.span() == gap.source.span()
                    && next.source.generation() == changed.source.generation())
        );
    }
}

#[test]
fn html_native_unrelated_siblings_do_not_renumber_same_name_occurrences() {
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, HTML);
    let fixture = Fixture::new(HTML, HTML.source.as_bytes());
    let budget = limits();
    let first = analyze(
        &analyzer,
        &request(&fixture.snapshot, &fixture.source, HTML, &budget),
        &ExtensionSupport::default(),
    );
    let edited = HTML
        .source
        .replace("<main>", "<main><aside />")
        .replace("key='three'", "title='other' key='three'");
    let changed = fixture.rewrite(edited.as_bytes());
    let next = analyze(
        &analyzer,
        &request(&changed.snapshot, &changed.source, HTML, &budget),
        &ExtensionSupport::default(),
    );
    assert_eq!(
        next.document().entities.len(),
        first.document().entities.len() + 2
    );
    assert!(markup_ids(first.document()).is_subset(&markup_ids(next.document())));
}

#[test]
fn html_native_unmatched_end_tags_remain_explicit_source_gaps() {
    let source = "<main>text</missing><item /></main>";
    let result = output(source);
    let gap = result
        .document()
        .skipped_regions
        .iter()
        .find(|gap| gap.detail == "html-unmatched-end-tag")
        .unwrap();
    let span = gap.source.span();
    assert_eq!(
        &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()],
        "</missing>"
    );
    assert_eq!(
        result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::MarkupElement)
            .count(),
        2
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "missing")
    );
}

#[test]
fn html_native_oversized_native_names_do_not_claim_complete_structure() {
    let name = format!("x-{}", "a".repeat(1100));
    let source = format!("<{name}>text</{name}>");
    let result = output(&source);
    assert!(!result.document().diagnostics.is_empty());
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == name)
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.reason == SkippedRegionReason::ParseError)
    );
}

fn template_definition_at(
    document: &rootlight_ir::NormalizedIrDocument,
    source: &str,
    token: std::ops::Range<u64>,
    extent: std::ops::Range<u64>,
    name: &str,
    kind: EntityKind,
) -> rootlight_ids::SymbolId {
    let definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == token.start
                && site.source.span().end_byte() == token.end
        })
        .collect();
    let [definition] = definitions.as_slice() else {
        panic!("expected one source-authored template name: {name}")
    };
    let OccurrenceTarget::Resolved { symbol } = definition.target else {
        panic!("template name must define its own markup entity")
    };
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!((entity.kind, entity.canonical_name.as_str()), (kind, name));
    assert_eq!(entity.language, "html");
    let declaration = entity.evidence.source.as_ref().unwrap();
    assert_eq!(definition.evidence.source.as_ref(), Some(declaration));
    assert_eq!(declaration.span().file(), definition.source.span().file());
    assert_eq!(
        declaration.span().start_byte()..declaration.span().end_byte(),
        extent
    );
    let start = usize::try_from(token.start).unwrap();
    let end = usize::try_from(token.end).unwrap();
    assert_eq!(&source[start..end], name);
    assert_eq!(
        definition.source.content_hash(),
        content_hash(source.as_bytes())
    );
    assert_eq!(declaration.content_hash(), content_hash(source.as_bytes()));
    symbol
}

#[test]
fn html_template_markup_keeps_physical_names_and_host_ownership_through_mime_edit() {
    let source = include_str!("../fixtures/html_text_templates/reorder-list.html");
    assert_eq!(source.as_bytes().get(374..375), Some(b"e".as_slice()));
    assert_eq!(
        source.as_bytes().get(384..390),
        Some(b"\r\n    ".as_slice())
    );
    let first = output(source);
    let document = first.document();
    let row = template_definition_at(
        document,
        source,
        665..668,
        664..877,
        "row",
        EntityKind::MarkupElement,
    );
    let repeat = template_definition_at(
        document,
        source,
        669..674,
        669..690,
        "v-for",
        EntityKind::MarkupAttribute,
    );
    let key = template_definition_at(
        document,
        source,
        691..695,
        691..705,
        ":key",
        EntityKind::MarkupAttribute,
    );
    let sibling = template_definition_at(
        document,
        source,
        981..983,
        980..1256,
        "tr",
        EntityKind::MarkupElement,
    );
    let host = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::MarkupElement
                && entity.canonical_name == "script"
                && entity.evidence.source.as_ref().unwrap().span().start_byte() == 346
        })
        .unwrap();
    let table = template_definition_at(
        document,
        source,
        596..601,
        595..895,
        "table",
        EntityKind::MarkupElement,
    );
    let div = template_definition_at(
        document,
        source,
        393..396,
        392..909,
        "div",
        EntityKind::MarkupElement,
    );
    for (child, owner) in [
        (row, table),
        (table, div),
        (div, host.id),
        (repeat, row),
        (key, row),
    ] {
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.object == RelationEndpoint::Entity(child)
            })
            .collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].subject, RelationEndpoint::Entity(owner));
    }
    let binder = authored_v_for_binder_at(document, source, 676..680, "item");
    let declaration = document
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Declaration && site.source == binder.source)
        .expect("written loop binder");
    assert_eq!(declaration.enclosing, Some(repeat));
    assert_eq!(declaration.target, binder.target);
    let whole = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::StringEvidence
                && site.syntax_kind == "html.text.string"
                && site.source.span().start_byte() == 676
                && site.source.span().end_byte() == 689
        })
        .unwrap();
    assert_eq!(binder.enclosing, whole.enclosing);
    assert_eq!(binder.provenance, whole.provenance);
    assert!(!document.entities.iter().any(|entity| {
        entity.kind == EntityKind::Variable
            && entity.evidence.source.as_ref().is_some_and(|source| {
                source.span().start_byte() == 676 && source.span().end_byte() == 680
            })
    }));
    assert!(!document.relations.iter().any(|edge| {
        edge.subject == RelationEndpoint::Occurrence(binder.id)
            && edge.predicate == RelationPredicate::RefersTo
    }));

    for (start, end) in [(384, 915), (972, 1262)] {
        let gaps: Vec<_> = document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.detail == "html-template-semantics-unavailable"
                    && gap.source.span().start_byte() == start
                    && gap.source.span().end_byte() == end
            })
            .collect();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].domain, rootlight_ir::FactDomain::Relations);
        assert_eq!(
            gaps[0].reason,
            rootlight_ir::SkippedRegionReason::UnsupportedConstruct
        );
        assert!(!document.entities.iter().any(|entity| {
            let span = entity.evidence.source.as_ref().unwrap().span();
            span.start_byte() >= start
                && span.end_byte() <= end
                && (entity.kind == EntityKind::Module || entity.language != "html")
        }));
        assert!(!document.occurrences.iter().any(|site| {
            site.source.span().start_byte() >= start
                && site.source.span().end_byte() <= end
                && !matches!(
                    (site.role, site.syntax_kind.as_str()),
                    (OccurrenceRole::Definition, _)
                        | (
                            OccurrenceRole::Declaration,
                            "html.vue_v_for_binder.declaration"
                        )
                        | (
                            OccurrenceRole::StringEvidence,
                            "html.text.string" | "html.vue_v_for_binder_text.string"
                        )
                        | (
                            OccurrenceRole::Documentation,
                            "html.comment.comment" | "html.comment.documentation"
                        )
                )
        }));
        assert!(document.occurrences.iter().any(|site| {
            site.source.span().start_byte() >= start
                && site.source.span().end_byte() <= end
                && site.role == OccurrenceRole::StringEvidence
                && site.syntax_kind == "html.text.string"
        }));
    }
    let mut edited = source.as_bytes().to_vec();
    edited[374] = b'X';
    let edited = std::str::from_utf8(&edited).unwrap();
    let changed = output(edited);
    assert!(
        !changed
            .document()
            .occurrences
            .iter()
            .any(|site| { site.syntax_kind == "html.vue_v_for_binder_text.string" })
    );
    assert!(!changed.document().entities.iter().any(|entity| {
        let span = entity.evidence.source.as_ref().unwrap().span();
        span.start_byte() >= 384 && span.end_byte() <= 915
    }));
    assert_eq!(
        template_definition_at(
            changed.document(),
            edited,
            981..983,
            980..1256,
            "tr",
            EntityKind::MarkupElement
        ),
        sibling
    );
    let outside = |document: &rootlight_ir::NormalizedIrDocument| {
        document
            .entities
            .iter()
            .filter(|entity| {
                let span = entity.evidence.source.as_ref().unwrap().span();
                !(span.start_byte() >= 384 && span.end_byte() <= 915)
            })
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(outside(document), outside(changed.document()));
    assert!(changed.document().skipped_regions.iter().any(|gap| {
        gap.detail == "html-embedded-analysis-unavailable"
            && gap.source.span().start_byte() == 384
            && gap.source.span().end_byte() == 915
    }));
    assert_eq!(output(source).document(), document);
}

fn authored_v_for_binder_at<'doc>(
    document: &'doc rootlight_ir::NormalizedIrDocument,
    source: &str,
    bytes: std::ops::Range<u64>,
    name: &str,
) -> &'doc rootlight_ir::OccurrenceRecord {
    let rows = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "html.vue_v_for_binder_text.string")
        .collect::<Vec<_>>();
    let [site] = rows.as_slice() else {
        panic!("one authored binder span: {rows:?}");
    };
    let span = site.source.span();
    assert_eq!(span.start_byte()..span.end_byte(), bytes);
    assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
    assert_eq!(site.role, OccurrenceRole::StringEvidence);
    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
    assert_eq!(
        site.target,
        OccurrenceTarget::Unresolved {
            text_hash: content_hash(name.as_bytes()),
        }
    );
    site
}

#[test]
fn html_binder_declarations_respect_exact_syntax_admission_and_replay() {
    let source = concat!(
        "<script type='text/x-template'><li v-for='item in rows'></li></script>",
        "<li v-for='part in parts'>{{ part.name }}</li>",
    );
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, HTML);
    let fixture = Fixture::new(HTML, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, HTML, &budget);
    let required = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let (_output, original) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        original.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    assert!(required < original.syntax_fact_count());

    let next = fixture.next_generation();
    for (records, declarations) in [(required, 0), (original.syntax_fact_count(), 2)] {
        let budget = limits_with_syntax_records(records);
        let input = request(&next.snapshot, &next.source, HTML, &budget);
        let (fresh, captured) = analyzer
            .analyze_and_capture(
                &input,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert!(captured.syntax_fact_count() <= records);
        assert_eq!(
            captured.required_syntax_fact_count(&deadline()).unwrap(),
            required
        );
        assert_eq!(
            fresh
                .document()
                .occurrences
                .iter()
                .filter(|site| { site.syntax_kind == "html.vue_v_for_binder.declaration" })
                .count(),
            declarations
        );
        let replay = analyzer
            .analyze_from_artifact(
                &input,
                &captured,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(fresh.document(), replay.document());
        assert_eq!(fresh.report(), replay.report());
    }
}

#[test]
fn html_template_script_declares_only_its_written_loop_binders() {
    let source = "<script src='absent.js'></script><script type='text/x-template'><ul><li v-for='(entry, position) in entries' :key='entry.key'></li></ul></script><aside v-for='outer in extras'></aside>";
    let result = output(source);
    let doc = result.document();
    let owner = doc
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::MarkupAttribute
                && entity.canonical_name == "v-for"
                && entity.evidence.source.as_ref().is_some_and(|at| {
                    at.span().start_byte() == u64::try_from(source.find("v-for=").unwrap()).unwrap()
                })
        })
        .expect("written guest directive");
    let declarations: Vec<_> = doc
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "html.vue_v_for_binder.declaration")
        .collect();
    assert_eq!(declarations.len(), 2);
    for name in ["entry", "position"] {
        let start = u64::try_from(source.find(name).unwrap()).unwrap();
        let text = doc
            .occurrences
            .iter()
            .find(|site| {
                site.syntax_kind == "html.vue_v_for_binder_text.string"
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + u64::try_from(name.len()).unwrap()
            })
            .unwrap();
        let site = declarations
            .iter()
            .find(|site| site.source == text.source)
            .unwrap();
        assert_eq!(site.role, OccurrenceRole::Declaration);
        assert_eq!(site.enclosing, Some(owner.id));
        assert_eq!(
            site.target,
            OccurrenceTarget::Unresolved {
                text_hash: content_hash(name.as_bytes())
            }
        );
        assert!(
            !doc.relations
                .iter()
                .any(|edge| edge.subject == RelationEndpoint::Occurrence(site.id))
        );
    }
    assert!(
        doc.skipped_regions
            .iter()
            .any(|gap| gap.detail == "html-template-semantics-unavailable")
    );
}

#[test]
fn html_corroborates_written_loop_syntax_within_its_lexical_subtree() {
    let source = concat!(
        "<ol><li v-for='row in entries'><b :title='row.name'></b></li></ol>",
        "<div v-for='part in outer'><div v-for='part in inner'>{{ part.name }}</div></div>",
        "<ul v-for='quiet in values'><li v-pre>{{ quiet }}</li></ul>",
        "<section v-for='opaque in values' v-html='body'>{{ opaque }}</section>",
        "<aside v-for='near in items'></aside><b :title='near'></b>",
    );
    let result = output(source);
    let document = result.document();
    for (written, name, declared) in [
        ("row in entries", "row", true),
        ("part in outer", "part", false),
        ("part in inner", "part", true),
        ("quiet in values", "quiet", false),
        ("opaque in values", "opaque", false),
        ("near in items", "near", false),
    ] {
        let start = u64::try_from(source.find(written).unwrap()).unwrap();
        let token = start..start + u64::try_from(name.len()).unwrap();
        let evidence = document
            .occurrences
            .iter()
            .find(|site| {
                site.syntax_kind == "html.vue_v_for_binder_text.string"
                    && (site.source.span().start_byte()..site.source.span().end_byte()) == token
            })
            .expect("exact written binder");
        let declarations = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source == evidence.source && site.role == OccurrenceRole::Declaration
            })
            .collect::<Vec<_>>();
        assert_eq!(declarations.len(), usize::from(declared), "{name}");
        if let [declaration] = declarations.as_slice() {
            assert_eq!(declaration.enclosing, evidence.enclosing);
            assert_eq!(declaration.target, evidence.target);
        }
    }
}

#[test]
fn html_authored_guest_binder_text_requires_a_clean_static_template() {
    let template = "<widget v-for='entry in rows' :key='entry.id'></widget>";
    let source = format!(
        "<main>é\r\n<script>const written = \"{template}\";</script><script type='text/x-template' id='t'>{template}</script></main>"
    );
    let first = source.rfind("entry in rows").unwrap();
    let start = u64::try_from(first).unwrap();
    let result = output(&source);
    let document = result.document();
    authored_v_for_binder_at(document, &source, start..start + 5, "entry");
    let key = u64::try_from(source.rfind("entry.id").unwrap()).unwrap();
    assert!(!document.occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Reference && site.source.span().start_byte() == key
    }));

    for body in [
        "<widget v-pre v-for='entry in rows' :key='entry.id'></widget>",
        "<section v-pre><widget v-for='entry in rows'></widget></section>",
        "<widget v-for='(entry, ) in rows'></widget>",
        "<widget v-for='(entry, entry) in rows'></widget>",
        "<widget v-for='entry in rows' v-for='peer in rows' :key='entry.id'></widget>",
        "<widget v-for='entry in rows' :key='entry.id'></widget></broken>",
    ] {
        let source = format!("<main><script type='text/x-template' id='t'>{body}</script></main>");
        let result = output(&source);
        assert!(
            !result
                .document()
                .occurrences
                .iter()
                .any(|site| { site.syntax_kind == "html.vue_v_for_binder_text.string" })
        );
    }
}

#[test]
fn html_explicit_template_binder_evidence_matches_original_bytes() {
    let source = include_str!("../fixtures/html_text_templates/authored-v-for.html");
    let result = output(source);
    let document = result.document();
    let mut binders = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "html.vue_v_for_binder_text.string")
        .collect::<Vec<_>>();
    binders.sort_unstable_by_key(|site| site.source.span().start_byte());
    let expected = [
        (342..346, 342..355, "item"),
        (734..737, 734..748, "key"),
        (1073..1078, 1073..1094, "entry"),
        (1121..1124, 1121..1135, "key"),
        (1485..1489, 1484..1506, "stat"),
        (1491..1496, 1484..1506, "index"),
        (2023..2028, 2023..2046, "model"),
        (2318..2321, 2318..2332, "key"),
        (2628..2633, 2628..2649, "entry"),
        (2672..2675, 2672..2686, "key"),
        (2988..2992, 2987..3009, "stat"),
        (2994..2999, 2987..3009, "index"),
        (3459..3464, 3459..3482, "model"),
    ];
    assert_eq!(binders.len(), expected.len());
    for (site, (token, value, name)) in binders.into_iter().zip(expected) {
        let span = site.source.span();
        let bytes = usize::try_from(token.start).unwrap()..usize::try_from(token.end).unwrap();
        assert_eq!(&source[bytes], name);
        assert_eq!(span.start_byte()..span.end_byte(), token);
        assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
        assert_eq!(site.role, OccurrenceRole::StringEvidence);
        let hash = content_hash(name.as_bytes());
        assert_eq!(site.syntactic_text_hash, hash);
        assert_eq!(
            site.target,
            OccurrenceTarget::Unresolved { text_hash: hash }
        );
        let original_value = document
            .occurrences
            .iter()
            .find(|whole| {
                whole.syntax_kind == "html.text.string"
                    && (whole.source.span().start_byte()..whole.source.span().end_byte()) == value
            })
            .unwrap();
        assert_eq!(original_value.role, OccurrenceRole::StringEvidence);
        assert_eq!(site.enclosing, original_value.enclosing);
        assert_eq!(site.provenance, original_value.provenance);
        assert!(!document.relations.iter().any(|edge| {
            edge.subject == RelationEndpoint::Occurrence(site.id)
                && edge.predicate == RelationPredicate::RefersTo
        }));
    }
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| { entity.kind == EntityKind::Variable || entity.language != "html" })
    );
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "html-template-semantics-unavailable"
                && gap.domain == rootlight_ir::FactDomain::Relations)
            .count(),
        7
    );
}

#[test]
fn html_mounted_binder_text_keeps_wrapper_and_object_shorthand_bytes() {
    let source = include_str!("../fixtures/html_text_templates/mounted-commits.html");
    let result = output(source);
    let document = result.document();
    let mut binders = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "html.vue_v_for_binder_text.string")
        .collect::<Vec<_>>();
    binders.sort_unstable_by_key(|site| site.source.span().start_byte());
    let expected = [
        (119..125, 119..137, "branch"),
        (389..397, 387..431, "html_url"),
        (399..402, 387..431, "sha"),
        (404..410, 387..431, "author"),
        (412..418, 387..431, "commit"),
    ];
    assert_eq!(binders.len(), expected.len());
    for (site, (token, value, name)) in binders.into_iter().zip(expected) {
        let span = site.source.span();
        assert_eq!(span.start_byte()..span.end_byte(), token);
        assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
        assert_eq!(site.role, OccurrenceRole::StringEvidence);
        let hash = content_hash(name.as_bytes());
        assert_eq!(site.syntactic_text_hash, hash);
        assert_eq!(
            site.target,
            OccurrenceTarget::Unresolved { text_hash: hash }
        );
        let whole = document
            .occurrences
            .iter()
            .find(|whole| {
                whole.syntax_kind == "html.text.string"
                    && (whole.source.span().start_byte()..whole.source.span().end_byte()) == value
            })
            .unwrap();
        assert_eq!(whole.role, OccurrenceRole::StringEvidence);
        assert_eq!(site.enclosing, whole.enclosing);
        let declaration = document
            .occurrences
            .iter()
            .find(|candidate| {
                candidate.source == site.source && candidate.role == OccurrenceRole::Declaration
            })
            .expect("corroborated mounted declaration");
        assert_eq!(declaration.enclosing, site.enclosing);
        assert_eq!(declaration.target, site.target);
        assert!(!document.relations.iter().any(|edge| {
            edge.subject == RelationEndpoint::Occurrence(site.id)
                && matches!(
                    edge.predicate,
                    RelationPredicate::RefersTo | RelationPredicate::BindsTo
                )
        }));
    }
    assert!(document.skipped_regions.iter().any(|gap| {
        gap.detail == "html-dom-semantics-unavailable"
            && gap.domain == rootlight_ir::FactDomain::Relations
    }));

    let mut edited = source.as_bytes().to_vec();
    assert_eq!(&edited[380..385], b"v-for");
    edited[382] = b'x';
    let edited_source = std::str::from_utf8(&edited).unwrap();
    let edited = output(edited_source);
    let edited = edited.document();
    let changed = authored_v_for_binder_at(edited, edited_source, 119..125, "branch");
    assert_eq!(changed.role, OccurrenceRole::StringEvidence);
    assert!(edited.occurrences.iter().any(|site| {
        site.syntax_kind == "html.text.string"
            && (
                site.source.span().start_byte(),
                site.source.span().end_byte(),
            ) == (387, 431)
    }));
    assert_eq!(output(source).document(), document);
}

#[test]
fn html_mounted_binder_text_refuses_suppressed_duplicate_and_malformed_directives() {
    for (markup, value) in [
        (
            "<section v-pre><p v-for='item in rows'></p></section>",
            "item in rows",
        ),
        (
            "<p v-for='item in rows' V-FOR='other in rows'></p>",
            "item in rows",
        ),
        (
            "<p v-for='{ item: renamed, other } in rows'></p>",
            "{ item: renamed, other } in rows",
        ),
        (
            "<p v-for='(item, item) in rows'></p>",
            "(item, item) in rows",
        ),
        ("<p v-for='(item, ) in rows'></p>", "(item, ) in rows"),
    ] {
        let result = output(markup);
        let document = result.document();
        assert!(
            !document
                .occurrences
                .iter()
                .any(|site| { site.syntax_kind == "html.vue_v_for_binder_text.string" }),
            "{markup}"
        );
        let start = u64::try_from(markup.find(value).unwrap()).unwrap();
        let end = start + u64::try_from(value.len()).unwrap();
        assert!(
            document.occurrences.iter().any(|site| {
                site.syntax_kind == "html.text.string"
                    && (
                        site.source.span().start_byte(),
                        site.source.span().end_byte(),
                    ) == (start, end)
            }),
            "{markup}"
        );
    }
}

#[test]
fn html_template_markup_remains_generic_and_refuses_unsupported_bodies() {
    let source = "<main>é\r\n<script type='text/x-template' id='first'><widget v-for='item in rows' :key='item.id'></widget></script><script type='text/x-template' id='second'><entry active /></script></main>";
    let result = output(source);
    let document = result.document();
    for (name, written, kind) in [
        (
            "widget",
            "<widget v-for='item in rows' :key='item.id'></widget>",
            EntityKind::MarkupElement,
        ),
        ("entry", "<entry active />", EntityKind::MarkupElement),
        ("v-for", "v-for='item in rows'", EntityKind::MarkupAttribute),
        (":key", ":key='item.id'", EntityKind::MarkupAttribute),
    ] {
        let token = u64::try_from(source.find(name).unwrap()).unwrap();
        let start = u64::try_from(source.find(written).unwrap()).unwrap();
        let end = start + u64::try_from(written.len()).unwrap();
        template_definition_at(
            document,
            source,
            token..token + u64::try_from(name.len()).unwrap(),
            start..end,
            name,
            kind,
        );
    }
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Module)
            .count(),
        1
    );
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.language != "html")
    );
    assert!(!document.occurrences.iter().any(|site| matches!(
        site.role,
        OccurrenceRole::CallSite | OccurrenceRole::Read | OccurrenceRole::Write
    )));
    let references: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference)
        .collect();
    assert_eq!(references.len(), 3);
    for site in references {
        let span = site.source.span();
        let start = usize::try_from(span.start_byte()).unwrap();
        let end = usize::try_from(span.end_byte()).unwrap();
        assert!(matches!(&source[start..end], "main" | "script"));
    }
    for (attributes, body) in [
        ("type='text/x-template'", "function hidden() { return 1; }"),
        ("type='text/x-template'", "{\"key\": 1}"),
        ("type='text/x-template'", "<broken><"),
        (
            "type='text/x-template' src='external.html'",
            "<hidden></hidden>",
        ),
        (
            "type='text/x-template' language='javascript'",
            "<hidden></hidden>",
        ),
        ("type='text/x-template' lang='html'", "<hidden></hidden>"),
        (
            "type='text/x-template' type='text/x-template'",
            "<hidden></hidden>",
        ),
        ("type='text/x-template; charset=utf-8'", "<hidden></hidden>"),
        ("type='text/X-template'", "<hidden></hidden>"),
        ("type='text/x-templatX'", "<hidden></hidden>"),
        ("type='text/x-templ&#97;te'", "<hidden></hidden>"),
        ("type='application/json'", "<hidden></hidden>"),
    ] {
        let source = format!("<script {attributes}>{body}</script>");
        let result = output(&source);
        assert!(
            !result.document().entities.iter().any(|entity| {
                entity.canonical_name == "hidden"
                    || entity.canonical_name == "broken"
                    || entity.language != "html"
            }),
            "{attributes}: {body}"
        );
        assert!(
            result.document().skipped_regions.iter().any(|gap| {
                matches!(
                    gap.detail.as_str(),
                    "html-embedded-analysis-unavailable" | "html-embedded-parse-error"
                ) && gap.source.span().start_byte()
                    == u64::try_from(source.find(body).unwrap()).unwrap()
                    && gap.source.span().end_byte()
                        == u64::try_from(source.find(body).unwrap() + body.len()).unwrap()
            }),
            "{attributes}: {body}"
        );
    }
}

#[test]
fn html_template_markup_refuses_an_unmatched_close_without_hiding_its_sibling() {
    use rootlight_ir::SkippedRegionReason;

    for (body, detail, reason) in [
        (
            "<panel>text</orphan><item /></panel>",
            "html-embedded-analysis-unavailable",
            SkippedRegionReason::UnsupportedConstruct,
        ),
        (
            "<panel></panel></orphan>",
            "html-embedded-parse-error",
            SkippedRegionReason::ParseError,
        ),
    ] {
        let sibling = "<entry data-key='kept'></entry>";
        let source = format!(
            "<main><script type='text/x-template'>{body}</script><script type='text/x-template'>{sibling}</script></main>"
        );
        let result = output(&source);
        let document = result.document();
        let start = u64::try_from(source.find(body).unwrap()).unwrap();
        let end = start + u64::try_from(body.len()).unwrap();
        assert!(
            !document.entities.iter().any(|entity| {
                let span = entity.evidence.source.as_ref().unwrap().span();
                span.start_byte() >= start && span.end_byte() <= end
            }),
            "{body}"
        );
        assert!(
            !document.occurrences.iter().any(|site| {
                site.source.span().start_byte() >= start && site.source.span().end_byte() <= end
            }),
            "{body}"
        );
        let gaps: Vec<_> = document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.source.span().start_byte() == start && gap.source.span().end_byte() == end
            })
            .collect();
        assert_eq!(gaps.len(), 1, "{body}");
        assert_eq!(gaps[0].detail, detail, "{body}");
        assert_eq!(gaps[0].domain, rootlight_ir::FactDomain::Entities);
        assert_eq!(gaps[0].reason, reason, "{body}");
        assert_eq!(
            gaps[0].source.content_hash(),
            content_hash(source.as_bytes())
        );
        let sibling_start = u64::try_from(source.find(sibling).unwrap()).unwrap();
        let sibling_end = sibling_start + u64::try_from(sibling.len()).unwrap();
        template_definition_at(
            document,
            &source,
            sibling_start + 1..sibling_start + 6,
            sibling_start..sibling_end,
            "entry",
            EntityKind::MarkupElement,
        );
        assert_eq!(
            document
                .skipped_regions
                .iter()
                .filter(|gap| {
                    gap.detail == "html-template-semantics-unavailable"
                        && gap.source.span().start_byte() == sibling_start
                        && gap.source.span().end_byte() == sibling_end
                })
                .count(),
            1
        );
    }
}
