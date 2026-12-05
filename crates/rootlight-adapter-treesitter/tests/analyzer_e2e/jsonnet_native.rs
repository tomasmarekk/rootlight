//! Written Jsonnet identities are source exact; evaluation and import targets
//! remain outside the finite ordered-reference contract.

use super::*;

const CASE: LanguageCase = LanguageCase {
    name: "jsonnet",
    path: "written.jsonnet",
    frontend: "tree-sitter-jsonnet-0.0.1",
    source: "",
    generated: false,
    body_before: "",
    body_after: "",
};

const PRIMITIVES: &[u8] = include_bytes!("../fixtures/jsonnet/primitives.jsonnet");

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
    assert!(
        result
            .document()
            .entities
            .iter()
            .all(|entity| entity.language == "jsonnet")
    );
    for site in &result.document().occurrences {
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
    assert!(
        result
            .document()
            .relations
            .iter()
            .all(|edge| edge.predicate != RelationPredicate::Calls)
    );
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(!result.document().skipped_regions.is_empty());
    result
}

fn definition(result: &AnalysisOutput, source: &[u8], name: &str, kind: EntityKind) -> SymbolId {
    let entities: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == kind && entity.canonical_name == name)
        .collect();
    assert_eq!(entities.len(), 1, "one written {kind:?} {name}");
    let target = entities[0].id;
    let sites: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == OccurrenceTarget::Resolved { symbol: target }
        })
        .collect();
    assert_eq!(sites.len(), 1);
    let span = sites[0].source.span();
    assert_eq!(
        &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()],
        name.as_bytes()
    );
    target
}

fn references(result: &AnalysisOutput, target: SymbolId) -> usize {
    result
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.target == OccurrenceTarget::Resolved { symbol: target }
        })
        .count()
}

fn native(source: &[u8]) -> tree_sitter::Tree {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_jsonnet::LANGUAGE.into())
        .unwrap();
    parser.parse(source, None).unwrap()
}

#[test]
fn ordered_locals_formals_and_callee_reads_keep_four_exact_targets_without_calls() {
    let result = output("written.jsonnet", PRIMITIVES);
    for (name, kind) in [
        ("BASE", EntityKind::Variable),
        ("choose", EntityKind::Function),
        ("value", EntityKind::Parameter),
        ("selected", EntityKind::Variable),
    ] {
        let id = definition(&result, PRIMITIVES, name, kind);
        assert_eq!(references(&result, id), 1, "{name}");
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
    assert_eq!(
        result
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference)
            .count(),
        4
    );
    assert_eq!(
        result
            .document()
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::RefersTo)
            .count(),
        4
    );
    let alternate = output("written.libsonnet", PRIMITIVES);
    assert_eq!(
        alternate
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
            .count(),
        4
    );
}

#[test]
fn object_methods_and_fields_keep_written_names_without_object_read_targets() {
    let source = b"{ method(value):: value, field: 1 }";
    let result = output("written.libsonnet", source);
    for (name, kind) in [
        ("method", EntityKind::Function),
        ("value", EntityKind::Parameter),
        ("field", EntityKind::Field),
    ] {
        definition(&result, source, name, kind);
    }
    assert!(
        result
            .document()
            .occurrences
            .iter()
            .all(|site| site.role != OccurrenceRole::Reference)
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail.contains("jsonnet-written-use"))
    );
}

#[test]
fn defaults_nested_closures_and_lazy_forward_uses_never_adopt_a_global_target() {
    for (source, marker) in [
        (
            b"local VALUE = 1; local choose(VALUE=VALUE) = VALUE; choose()".as_slice(),
            b"VALUE=VALUE".as_slice(),
        ),
        (
            b"local VALUE = 1; local outer(VALUE) = local inner() = VALUE; inner(); outer(2)",
            b"inner() = VALUE",
        ),
        (b"local first = second, second = 1; first", b"= second"),
    ] {
        assert!(!native(source).root_node().has_error());
        let result = output("written.jsonnet", source);
        let start = source
            .windows(marker.len())
            .position(|part| part == marker)
            .unwrap()
            + marker.len()
            - if marker.ends_with(b"VALUE") { 5 } else { 6 };
        assert!(
            result
                .document()
                .occurrences
                .iter()
                .all(|site| site.role != OccurrenceRole::Reference
                    || site.source.span().start_byte() != u64::try_from(start).unwrap())
        );
        assert!(
            result
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail.contains("jsonnet-written-use"))
        );
    }
}

#[test]
fn native_clean_jrsonnet_extensions_and_invalid_standard_escapes_have_no_authority() {
    for source in [
        b"local value = null; value ?? 1".as_slice(),
        b"local value = {}; value?.member",
        b"local [first, ...rest] = [1, 2]; first",
        b"local {first, second: renamed} = {}; renamed",
        b"local ? = 1; 2",
        b"local VALUE = 1; [k + v for [k]: v in { a: 2 }]",
        br"local value = '\q'; value",
        b"local value = import |||\n  path\n|||; value",
    ] {
        assert!(
            !native(source).root_node().has_error(),
            "negative requires native overacceptance: {}",
            String::from_utf8_lossy(source)
        );
        let result = output("written.jsonnet", source);
        assert!(result.document().entities.iter().all(|entity| !matches!(
            entity.kind,
            EntityKind::Function | EntityKind::Parameter | EntityKind::Variable | EntityKind::Field
        )));
        assert!(result.document().occurrences.iter().all(|site| !matches!(
            site.role,
            OccurrenceRole::Definition | OccurrenceRole::Reference
        )));
        assert!(
            result
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail.contains("jsonnet-complete-native"))
        );
    }
}

#[test]
fn standard_underscores_optional_else_importbin_and_multiline_strings_keep_definitions() {
    for source in [
        b"local value = 1_000_000; if true then value".as_slice(),
        b"local value = 0.000_001; value",
        b"local value = importbin 'payload.bin'; value",
        b"local value = 'line\nline'; value",
        b"local value = @'question?? and optional?. are text'; value",
        b"local value = |||\n  block\n|||; value",
    ] {
        assert!(!native(source).root_node().has_error());
        let result = output("written.jsonnet", source);
        let target = definition(&result, source, "value", EntityKind::Variable);
        assert_eq!(references(&result, target), 1);
    }
}

#[test]
fn exact_identity_floor_keeps_full_function_context_and_all_four_targets_on_replay() {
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
        let fixture = Fixture::new(CASE, PRIMITIVES);
        let initial = limits();
        let demand = provider
            .required_syntax_fact_count(
                &request(&fixture.snapshot, &fixture.source, CASE, &initial).to_parse_request(),
                &deadline(),
            )
            .unwrap();
        assert!(demand > 0);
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
            ("jsonnet.binding_context.signature", 1),
            ("jsonnet.lexical_context.signature", 1),
            ("jsonnet.local.reference", 2),
            ("jsonnet.module.reference", 2),
        ] {
            assert_eq!(
                parsed
                    .facts()
                    .iter()
                    .filter(|fact| fact.syntax_kind().as_str() == label)
                    .count(),
                count,
                "{label} deferred={deferred}"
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
        for (name, kind) in [
            ("BASE", EntityKind::Variable),
            ("choose", EntityKind::Function),
            ("value", EntityKind::Parameter),
            ("selected", EntityKind::Variable),
        ] {
            assert_eq!(
                references(&replay, definition(&replay, PRIMITIVES, name, kind)),
                1
            );
        }
        let refused_budget = limits_with_syntax_records(demand - 1);
        let refused = request(&fixture.snapshot, &fixture.source, CASE, &refused_budget);
        assert!(
            rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &refused.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline()
            )
            .is_err()
        );
    }
}

#[test]
fn encoded_native_names_keep_physical_spans_and_decoded_spelling_hashes() {
    let text = std::str::from_utf8(PRIMITIVES)
        .unwrap()
        .replace('\n', "\r\n");
    for encoding in ["utf-8", "utf-16le", "utf-16be"] {
        let mut raw = match encoding {
            "utf-8" => vec![0xef, 0xbb, 0xbf],
            "utf-16le" => vec![0xff, 0xfe],
            "utf-16be" => vec![0xfe, 0xff],
            _ => unreachable!(),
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
        let fixture = Fixture::new(CASE, &raw);
        let provider = Arc::new(provider());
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
        assert_eq!(
            result
                .document()
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .count(),
            4
        );
        assert_eq!(
            result
                .document()
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference
                    && matches!(site.target, OccurrenceTarget::Resolved { .. }))
                .count(),
            4
        );
        for site in &result.document().occurrences {
            assert_eq!(site.source.content_hash(), content_hash(&raw));
            if !matches!(
                site.role,
                OccurrenceRole::Definition | OccurrenceRole::Reference
            ) {
                continue;
            }
            let span = site.source.span();
            let spelling = if encoding == "utf-8" {
                String::from_utf8(
                    raw[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()]
                        .to_vec(),
                )
                .unwrap()
            } else {
                let (pairs, remainder) = raw[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()]
                    .as_chunks::<2>();
                assert!(remainder.is_empty());
                let units: Vec<_> = pairs
                    .iter()
                    .copied()
                    .map(|pair| {
                        if encoding == "utf-16le" {
                            u16::from_le_bytes(pair)
                        } else {
                            u16::from_be_bytes(pair)
                        }
                    })
                    .collect();
                String::from_utf16(&units).unwrap()
            };
            assert_eq!(site.syntactic_text_hash, content_hash(spelling.as_bytes()));
            assert!(matches!(
                spelling.as_str(),
                "BASE" | "choose" | "value" | "selected"
            ));
        }
    }
}

#[test]
#[ignore = "requires the pinned original116 and registered205 physical source snapshots"]
fn original_and_representative_written_functions_and_parameters_keep_exact_source_spans() {
    let root = std::env::var_os("ROOTLIGHT_TESTING_CORPUS")
        .map(std::path::PathBuf::from)
        .expect("explicit testing corpus root is required");
    for (path, length, function, function_span, parameter, parameter_span) in [
        (
            "116_Jsonnet_cluster-monitoring/utils.libsonnet",
            9829,
            "join_objects",
            420..432,
            "objs",
            433..437,
        ),
        (
            "205_Jsonnet_jsonnet-libs/ksonnet-util/util.libsonnet",
            11357,
            "util",
            105..109,
            "k",
            110..111,
        ),
    ] {
        let source = std::fs::read(root.join(path)).unwrap();
        assert_eq!(source.len(), length);
        assert_eq!(&source[function_span.clone()], function.as_bytes());
        assert_eq!(&source[parameter_span.clone()], parameter.as_bytes());
        let result = output("physical.libsonnet", &source);
        for (name, kind, expected) in [
            (function, EntityKind::Function, function_span),
            (parameter, EntityKind::Parameter, parameter_span),
        ] {
            let sites: Vec<_> = result
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source.span().start_byte() == u64::try_from(expected.start).unwrap()
                        && site.source.span().end_byte() == u64::try_from(expected.end).unwrap()
                })
                .collect();
            assert_eq!(sites.len(), 1, "{path}: {name}");
            let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                panic!("written physical site resolves to its own declaration");
            };
            let entity = result
                .document()
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(entity.kind, kind);
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.language, "jsonnet");
        }
    }
}
