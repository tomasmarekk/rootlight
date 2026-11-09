//! Dedicated Starlark IR keeps written binders and exact lexical references.
//! These fixtures never execute Bazel, resolve a load label, or certify macro calls.

use super::*;

const CASE: LanguageCase = LanguageCase {
    name: "starlark",
    path: "written.bzl",
    frontend: "tree-sitter-starlark-1.3.0",
    source: "",
    generated: false,
    body_before: "",
    body_after: "",
};

fn output(path: &'static str, source: &[u8]) -> AnalysisOutput {
    let case = LanguageCase { path, ..CASE };
    let provider = Arc::new(provider());
    let fixture = Fixture::new(case, source);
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
    for occurrence in &result.document().occurrences {
        let start = usize::try_from(occurrence.source.span().start_byte()).unwrap();
        let end = usize::try_from(occurrence.source.span().end_byte()).unwrap();
        assert!(start < end && end <= source.len());
        assert_eq!(occurrence.source.content_hash(), content_hash(source));
        assert_eq!(
            occurrence.syntactic_text_hash,
            content_hash(&source[start..end])
        );
    }
    assert!(
        result
            .document()
            .entities
            .iter()
            .all(|entity| entity.language == "starlark")
    );
    assert!(
        result
            .document()
            .relations
            .iter()
            .all(|relation| relation.predicate != RelationPredicate::Calls)
    );
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(!result.document().skipped_regions.is_empty());
    result
}

fn definition(output: &AnalysisOutput, source: &[u8], name: &str, kind: EntityKind) -> SymbolId {
    let entities: Vec<_> = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == kind && entity.canonical_name == name)
        .collect();
    assert_eq!(entities.len(), 1, "one exact {kind:?} {name}");
    let id = entities[0].id;
    let written: Vec<_> = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == OccurrenceTarget::Resolved { symbol: id }
        })
        .collect();
    assert_eq!(written.len(), 1);
    let span = written[0].source.span();
    assert_eq!(
        &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()],
        name.as_bytes()
    );
    id
}

fn references(output: &AnalysisOutput, target: SymbolId) -> Vec<&rootlight_ir::OccurrenceRecord> {
    output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.target == OccurrenceTarget::Resolved { symbol: target }
        })
        .collect()
}

#[test]
fn clean_function_parameters_and_local_assignment_have_exact_starlark_identity() {
    let source = b"def choose(value):\n    local = value\n    return local\n";
    let result = output("written.bzl", source);
    let function = definition(&result, source, "choose", EntityKind::Function);
    let parameter = definition(&result, source, "value", EntityKind::Parameter);
    let local = definition(&result, source, "local", EntityKind::Variable);
    assert_eq!(references(&result, parameter).len(), 1);
    assert_eq!(references(&result, local).len(), 1);
    for child in [parameter, local] {
        assert!(
            result
                .document()
                .relations
                .iter()
                .any(|relation| relation.predicate == RelationPredicate::Contains
                    && relation.subject == RelationEndpoint::Entity(function)
                    && relation.object == RelationEndpoint::Entity(child))
        );
    }
}

#[test]
fn build_keyword_values_reference_module_variables_without_macro_calls() {
    let source = b"load(\"//:rules.bzl\", \"docker_push\")\nDOCKER_REGISTRY_URL = \"localhost:5000\"\ndocker_push(name = \"image\", registry = DOCKER_REGISTRY_URL)\n";
    let result = output("BUILD.bazel", source);
    let target = definition(&result, source, "DOCKER_REGISTRY_URL", EntityKind::Variable);
    assert_eq!(references(&result, target).len(), 1);
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "docker_push")
    );
    let workspace = b"PROMETHEUS_JAVA_VERSION = \"0.4.0\"\nmaven_jar(artifact = \"client:\" + PROMETHEUS_JAVA_VERSION)\n";
    let result = output("WORKSPACE", workspace);
    let target = definition(
        &result,
        workspace,
        "PROMETHEUS_JAVA_VERSION",
        EntityKind::Variable,
    );
    assert_eq!(references(&result, target).len(), 1);
}

#[test]
fn duplicate_assignments_and_load_collisions_do_not_resolve_to_a_surviving_name() {
    for source in [
        &b"VALUE = 1\nVALUE = 2\nuse(value = VALUE)\n"[..],
        &b"load(\"//:rules.bzl\", \"VALUE\")\nVALUE = 1\nuse(value = VALUE)\n"[..],
        &b"load(\"//:rules.bzl\", VALUE = \"remote\")\nVALUE = 1\nuse(value = VALUE)\n"[..],
    ] {
        let result = output("written.bzl", source);
        assert!(
            !result
                .document()
                .entities
                .iter()
                .any(|entity| entity.canonical_name == "VALUE")
        );
        assert!(
            !result
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Reference
                    && matches!(site.target, OccurrenceTarget::Resolved { .. }))
        );
    }
}

#[test]
fn local_shadowing_never_falls_back_to_a_module_target() {
    let source = b"VALUE = 1\ndef choose():\n    VALUE = 2\n    return VALUE\n";
    let result = output("written.bzl", source);
    let locals: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "VALUE")
        .collect();
    assert_eq!(locals.len(), 2);
    let sites: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference)
        .collect();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].syntax_kind, "starlark.local.reference");
    let local = locals
        .iter()
        .find(|entity| {
            entity.container == sites[0].enclosing.map(rootlight_ir::ContainerRef::Entity)
        })
        .unwrap();
    assert_eq!(
        sites[0].target,
        OccurrenceTarget::Resolved { symbol: local.id }
    );
}

#[test]
fn python_only_shapes_never_donate_starlark_binding_authority() {
    for suffix in [
        "while True:\n    pass\n",
        "with value:\n    pass\n",
        "@decorator\ndef bad():\n    pass\n",
        "class Bad:\n    pass\n",
        "def bad(arg: int):\n    return arg\n",
        "value = f\"{VALUE}\"\n",
        "value = {1, 2}\n",
        "del VALUE\n",
        "exec \"VALUE = 2\"\n",
        "match VALUE:\n    case 1:\n        pass\n",
    ] {
        let source = format!("VALUE = 1\n{suffix}");
        let result = output("written.bzl", source.as_bytes());
        assert!(
            !result.document().entities.iter().any(|entity| matches!(
                entity.kind,
                EntityKind::Function | EntityKind::Parameter | EntityKind::Variable
            )),
            "{suffix}"
        );
        assert!(
            !result
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Reference
                    && matches!(site.target, OccurrenceTarget::Resolved { .. })),
            "{suffix}"
        );
    }
}

#[test]
fn written_function_identity_does_not_certify_bazel_host_file_acceptance() {
    let source = b"def written():\n    pass\n";
    let result = output("BUILD.bazel", source);
    definition(&result, source, "written", EntityKind::Function);
}

#[test]
fn bom_module_and_references_keep_the_full_original_byte_frame() {
    let source = b"\xef\xbb\xbfDOCKER_REGISTRY_URL = \"localhost:5000\"\nuse(registry = DOCKER_REGISTRY_URL)\n";
    let result = output("BUILD.bazel", source);
    let target = definition(&result, source, "DOCKER_REGISTRY_URL", EntityKind::Variable);
    assert_eq!(references(&result, target).len(), 1);
    let modules: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Module)
        .collect();
    assert_eq!(modules.len(), 1);
    let span = modules[0].evidence.source.as_ref().unwrap().span();
    assert_eq!(
        (span.start_byte(), span.end_byte()),
        (0, u64::try_from(source.len()).unwrap())
    );
}

#[test]
#[ignore = "requires the pinned original076 and registered201 physical source snapshots"]
fn original_corpus_obligations_keep_exact_variable_reference_and_function_spans() {
    let root = std::env::var_os("ROOTLIGHT_TESTING_CORPUS")
        .map(std::path::PathBuf::from)
        .expect("explicit testing corpus root is required");
    let build = std::fs::read(root.join("76_Starlark_colossus/BUILD.bazel")).unwrap();
    assert_eq!(build.len(), 2038);
    assert_eq!(&build[348..367], b"DOCKER_REGISTRY_URL");
    let result = output("BUILD.bazel", &build);
    let target = definition(&result, &build, "DOCKER_REGISTRY_URL", EntityKind::Variable);
    assert_eq!(
        references(&result, target)
            .iter()
            .filter(|site| site.source.span().start_byte() == 1324
                && site.source.span().end_byte() == 1343)
            .count(),
        1
    );
    let workspace = std::fs::read(root.join("76_Starlark_colossus/WORKSPACE")).unwrap();
    assert_eq!(workspace.len(), 9129);
    assert_eq!(&workspace[44..67], b"PROMETHEUS_JAVA_VERSION");
    let result = output("WORKSPACE", &workspace);
    definition(
        &result,
        &workspace,
        "PROMETHEUS_JAVA_VERSION",
        EntityKind::Variable,
    );
    let bzl =
        std::fs::read(root.join("201_Starlark_rules_python/python/private/py_info.bzl")).unwrap();
    let result = output("python/private/py_info.bzl", &bzl);
    definition(
        &result,
        &bzl,
        "_VenvSymlinkKind_typedef",
        EntityKind::Function,
    );
}

#[test]
fn native_clean_display_unpacking_cannot_publish_starlark_definitions_or_targets() {
    for source in [
        &b"VALUES = [1]\nCOPY = [*VALUES]\n"[..],
        &b"VALUES = {\"item\": 1}\nCOPY = {**VALUES}\n"[..],
    ] {
        let result = output("written.bzl", source);
        let document = result.document();
        assert!(!document.entities.iter().any(|entity| matches!(
            entity.kind,
            EntityKind::Function | EntityKind::Parameter | EntityKind::Variable
        )));
        assert!(
            !document
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition
                    || (site.role == OccurrenceRole::Reference
                        && matches!(site.target, OccurrenceTarget::Resolved { .. })))
        );
        assert!(
            document
                .relations
                .iter()
                .all(|relation| relation.predicate != RelationPredicate::RefersTo)
        );
        assert!(document.skipped_regions.iter().any(|gap| gap.detail
            == "starlark-full-clean-native-source-or-supported-lexical-context-unavailable"));
    }
}

#[test]
fn call_unpacking_values_keep_exact_references_without_callee_authority() {
    let source = b"ARGS = [1]\nKWARGS = {\"flag\": True}\ninvoke(*ARGS, **KWARGS)\n";
    let result = output("written.bzl", source);
    let document = result.document();
    for name in ["ARGS", "KWARGS"] {
        let target = definition(&result, source, name, EntityKind::Variable);
        let sites = references(&result, target);
        assert_eq!(
            sites.len(),
            1,
            "one exact call argument reference to {name}"
        );
        let site = sites[0];
        assert_eq!(site.syntax_kind, "starlark.module.reference");
        let span = site.source.span();
        assert_eq!(
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            name.as_bytes()
        );
        assert!(document.relations.iter().any(|relation| relation.predicate
            == RelationPredicate::RefersTo
            && relation.subject == RelationEndpoint::Occurrence(site.id)
            && relation.object == RelationEndpoint::Entity(target)
            && relation.evidence.source.as_ref() == Some(&site.source)));
    }
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
            .count(),
        2
    );
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference)
            .count(),
        2
    );
    assert!(
        document
            .relations
            .iter()
            .all(|relation| relation.predicate != RelationPredicate::Calls)
    );
    assert!(document.skipped_regions.iter().any(|gap| {
        let span = gap.source.span();
        gap.detail
            == "starlark-retained-written-use-does-not-prove-load-rule-macro-or-lexical-target"
            && source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap(),
            ) == Some(&b"invoke(*ARGS, **KWARGS)"[..])
    }));
}

#[test]
fn exact_native_identity_floor_keeps_lexical_context_and_reference_targets_on_replay() {
    let source = b"VALUE = 1\ndef choose(value):\n    local = value\n    return local + VALUE\n";
    for deferred in [false, true] {
        let config = RuntimeConfig::new(
            MAX_SOURCE_BYTES,
            MAX_SYNTAX_NODES,
            MAX_SYNTAX_DEPTH,
            32,
            64,
            1,
            16 * 1024 * 1024,
            ParserSettings::new(4096).unwrap(),
        )
        .unwrap();
        let provider = Arc::new(
            if deferred {
                TreeSitterProvider::new_deferred(config)
            } else {
                TreeSitterProvider::new(config)
            }
            .unwrap(),
        );
        let fixture = Fixture::new(CASE, source);
        let initial = limits();
        let demand = provider
            .required_syntax_fact_count(
                &request(&fixture.snapshot, &fixture.source, CASE, &initial).to_parse_request(),
                &deadline(),
            )
            .unwrap();
        let budget = limits_with_syntax_records(demand);
        let input = request(&fixture.snapshot, &fixture.source, CASE, &budget);
        let parsed = rootlight_adapter_sdk::execute_parse(
            provider.as_ref(),
            &input.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        for (label, count) in [
            ("starlark.binding_context.signature", 1),
            ("starlark.lexical_context.signature", 1),
            ("starlark.local.reference", 2),
            ("starlark.module.reference", 1),
        ] {
            assert_eq!(
                parsed
                    .facts()
                    .iter()
                    .filter(|fact| fact.syntax_kind().as_str() == label)
                    .count(),
                count,
                "deferred={deferred}: {label}"
            );
        }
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
        validate_ir_document(replay.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        for (name, kind) in [
            ("VALUE", EntityKind::Variable),
            ("choose", EntityKind::Function),
            ("value", EntityKind::Parameter),
            ("local", EntityKind::Variable),
        ] {
            let target = definition(&replay, source, name, kind);
            if name != "choose" {
                assert_eq!(
                    references(&replay, target).len(),
                    1,
                    "deferred={deferred}: {name}"
                );
            }
        }
        assert_eq!(
            replay
                .document()
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference)
                .count(),
            3
        );
        assert_eq!(
            replay
                .document()
                .relations
                .iter()
                .filter(|relation| relation.predicate == RelationPredicate::RefersTo)
                .count(),
            3
        );
        assert!(
            replay
                .document()
                .relations
                .iter()
                .all(|relation| relation.predicate != RelationPredicate::Calls)
        );
        for site in &replay.document().occurrences {
            let span = site.source.span();
            assert_eq!(site.source.content_hash(), content_hash(source));
            assert_eq!(
                site.syntactic_text_hash,
                content_hash(
                    &source[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()]
                )
            );
        }
    }
}

#[test]
fn valid_lambda_and_tuple_syntax_preserves_independent_written_function_headers() {
    let source =
        b"def written():\n    pass\nfirst, second = provider()\ncallback = lambda value: value\n";
    let result = output("written.bzl", source);
    definition(&result, source, "written", EntityKind::Function);
    assert!(
        result
            .document()
            .entities
            .iter()
            .all(|entity| entity.kind == EntityKind::Module || entity.canonical_name == "written")
    );
    assert!(
        !result
            .document()
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Reference
                && matches!(site.target, OccurrenceTarget::Resolved { .. }))
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail
                == "starlark-full-clean-native-source-or-supported-lexical-context-unavailable")
    );
}

#[test]
fn nested_tuple_collision_cannot_donate_a_surviving_function_binding() {
    let source = b"def written():\n    pass\n(first, (written, last)) = provider()\n";
    let result = output("written.bzl", source);
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "written")
    );
    assert!(
        !result
            .document()
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Definition
                || site.role == OccurrenceRole::Reference
                    && matches!(site.target, OccurrenceTarget::Resolved { .. }))
    );
}

#[test]
fn lambda_parameter_shadowing_never_adopts_a_module_or_function_target() {
    for source in [
        b"VALUE = 1\ncallback = lambda VALUE: VALUE\n".as_slice(),
        b"VALUE = 1\ndef written(value):\n    callback = lambda value: value\n    return callback\n",
    ] {
        let result = output("written.bzl", source);
        assert!(!result.document().occurrences.iter().any(|site| site.role == OccurrenceRole::Reference && matches!(site.target, OccurrenceTarget::Resolved { .. })));
        assert!(result.document().relations.iter().all(|relation| relation.predicate != RelationPredicate::RefersTo && relation.predicate != RelationPredicate::Calls));
        assert!(result.document().skipped_regions.iter().any(|gap| gap.detail == "starlark-full-clean-native-source-or-supported-lexical-context-unavailable"));
    }
}

fn assert_native_numeric_token(source: &[u8], literal: &[u8], kind: &str) {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_starlark::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "the numeric regression must exercise native-clean syntax"
    );
    let mut cursor = tree.walk();
    let mut count = 0;
    loop {
        let node = cursor.node();
        if node.kind() == kind && &source[node.byte_range()] == literal {
            count += 1;
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                assert_eq!(
                    count, 1,
                    "the native CST must contain the exact numeric token"
                );
                return;
            }
        }
    }
}

#[test]
fn native_clean_python_numeric_forms_keep_source_gaps_without_binding_authority() {
    for (literal, kind) in [
        ("1j", "integer"),
        ("1J", "integer"),
        ("0L", "integer"),
        ("0l", "integer"),
        ("0x1L", "integer"),
        ("0o7l", "integer"),
        ("0b1L", "integer"),
        ("1_1", "integer"),
        ("1_", "integer"),
        ("0xDE_AD", "integer"),
        ("0O1_1", "integer"),
        ("0b101", "integer"),
        ("0B001", "integer"),
        ("00", "integer"),
        ("0755", "integer"),
        ("1.5j", "float"),
        ("1e2J", "float"),
        ("1_1.3_1", "float"),
        ("1e+3_4", "float"),
    ] {
        let source = format!(
            "CONST = {literal}\ndef choose(value):\n    local = value\n    return local\nUSE = CONST\n"
        );
        assert_native_numeric_token(source.as_bytes(), literal.as_bytes(), kind);
        let result = output("written.bzl", source.as_bytes());
        let document = result.document();
        assert_eq!(document.files.len(), 1);
        let file = &document.files[0];
        assert_eq!(file.language, "starlark");
        assert_eq!(file.content_hash, content_hash(source.as_bytes()));
        let retained = file.evidence.source.as_ref().unwrap();
        assert_eq!(retained.span().start_byte(), 0);
        assert_eq!(retained.span().end_byte(), source.len() as u64);
        assert_eq!(retained.content_hash(), content_hash(source.as_bytes()));
        assert!(
            document
                .entities
                .iter()
                .all(|entity| entity.kind == EntityKind::Module),
            "{literal}"
        );
        assert!(
            !document.occurrences.iter().any(|site| matches!(
                site.role,
                OccurrenceRole::Definition | OccurrenceRole::Reference | OccurrenceRole::CallSite
            )),
            "{literal}"
        );
        assert!(document.relations.iter().all(|relation| !matches!(
            relation.predicate,
            RelationPredicate::Calls | RelationPredicate::RefersTo
        )));
        assert!(document.skipped_regions.iter().any(|gap| gap.detail
            == "starlark-full-clean-native-source-or-supported-lexical-context-unavailable"));
    }
}

#[test]
fn valid_numeric_tokens_keep_source_exact_definitions_and_local_module_references() {
    for (literal, token, kind) in [
        ("0", "0", "integer"),
        ("123", "123", "integer"),
        ("0xBEEF", "0xBEEF", "integer"),
        ("0XAF", "0XAF", "integer"),
        ("0x1e", "0x1e", "integer"),
        ("0o755", "0o755", "integer"),
        ("0O700", "0O700", "integer"),
        ("0.0", "0.0", "float"),
        (".5", ".5", "float"),
        ("1.", "1.", "float"),
        ("1e3", "1e3", "float"),
        ("1.25E-2", "1.25E-2", "float"),
        ("1.e-3", "1.e-3", "float"),
        (".5e+2", ".5e+2", "float"),
        ("00.5", "00.5", "float"),
        ("01e2", "01e2", "float"),
        ("-42", "42", "integer"),
        ("+2.5", "2.5", "float"),
    ] {
        let source = format!(
            "CONST = {literal}\ndef choose(value):\n    local = value\n    return local\nUSE = CONST\n"
        );
        assert_native_numeric_token(source.as_bytes(), token.as_bytes(), kind);
        let result = output("written.bzl", source.as_bytes());
        for (name, kind) in [
            ("CONST", EntityKind::Variable),
            ("choose", EntityKind::Function),
            ("value", EntityKind::Parameter),
            ("local", EntityKind::Variable),
            ("USE", EntityKind::Variable),
        ] {
            let symbol = definition(&result, source.as_bytes(), name, kind);
            if matches!(name, "CONST" | "value" | "local") {
                let uses = references(&result, symbol);
                assert_eq!(uses.len(), 1, "{literal} {name}");
                assert_eq!(uses[0].syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(
                    uses[0].source.content_hash(),
                    content_hash(source.as_bytes())
                );
            }
        }
        assert_eq!(
            result
                .document()
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .count(),
            5
        );
        assert_eq!(
            result
                .document()
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference)
                .count(),
            3
        );
    }
}

#[test]
fn numeric_lookalikes_inside_written_names_and_strings_do_not_trigger_literal_refusal() {
    let source = b"J = '1j_0L_0b101'\nVALUE = J\n";
    let result = output("written.bzl", source);
    let target = definition(&result, source, "J", EntityKind::Variable);
    definition(&result, source, "VALUE", EntityKind::Variable);
    assert_eq!(references(&result, target).len(), 1);
    assert_eq!(
        result
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
            .count(),
        2
    );
}
