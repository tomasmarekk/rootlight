//! Slang outline evidence stays source-exact across its two native shader dialects.
//! These tests do not execute shaders, resolve resources or infer body targets.

use super::*;

const CASE: LanguageCase = LanguageCase {
    name: "slang",
    path: "shader.slang",
    frontend: "tree-sitter-slang-0.3.1",
    source: "",
    generated: false,
    body_before: "",
    body_after: "",
};

fn output(source: &[u8]) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let fixture = Fixture::new(CASE, source);
    let result = analyze(
        &analyzer(&provider, CASE),
        &request(&fixture.snapshot, &fixture.source, CASE, &limits()),
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        result.document(),
        limits().ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let file = &result.document().files[0];
    assert_eq!(file.language, "slang");
    assert_eq!(file.content_hash, content_hash(source));
    let retained = file.evidence.source.as_ref().unwrap();
    assert_eq!(retained.span().start_byte(), 0);
    assert_eq!(retained.span().end_byte(), source.len() as u64);
    assert_eq!(retained.content_hash(), content_hash(source));
    assert!(
        result
            .document()
            .entities
            .iter()
            .all(|entity| entity.language == "slang")
    );
    assert!(!result.document().occurrences.iter().any(|site| matches!(
        site.role,
        OccurrenceRole::Reference | OccurrenceRole::CallSite
    )));
    assert!(!result.document().relations.iter().any(|edge| matches!(
        edge.predicate,
        RelationPredicate::RefersTo | RelationPredicate::Calls
    )));
    assert!(!result.document().skipped_regions.is_empty());
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
    result
}

fn function(output: &AnalysisOutput, source: &[u8], name: &str) {
    let entities: Vec<_> = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
        .collect();
    assert_eq!(entities.len(), 1, "{name}");
    let definitions: Vec<_> = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target
                    == OccurrenceTarget::Resolved {
                        symbol: entities[0].id,
                    }
        })
        .collect();
    assert_eq!(definitions.len(), 1);
    let site = definitions[0];
    let span = site.source.span();
    assert_eq!(
        &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()],
        name.as_bytes()
    );
    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
    assert_eq!(site.source.content_hash(), content_hash(source));
}

#[test]
fn preferred_slang_keeps_only_written_function_identity_without_parameter_or_body_bindings() {
    let source = include_bytes!("../fixtures/slang/primitives.slang");
    let result = output(source);
    function(&result, source, "adjust");
    assert_eq!(
        result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .count(),
        1
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| matches!(entity.kind, EntityKind::Parameter | EntityKind::Variable))
    );
}

#[test]
fn actual_glsl_compatible_shader_does_not_borrow_glsl_language_or_target_identity() {
    let source = include_bytes!("../fixtures/slang/blur_0x6F8D57E9.frag.slang");
    let result = output(source);
    function(&result, source, "main");
    assert_eq!(
        result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .count(),
        1
    );
}

#[test]
fn actual_source_recovered_by_both_parsers_retains_source_and_explicit_refusal() {
    let source = include_bytes!("../fixtures/slang/intro_0xE67752B1.frag.slang");
    let result = output(source);
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Function)
    );
    assert!(
        !result
            .document()
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Definition)
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail
                == "slang-whole-clean-source-backend-or-supported-owner-unavailable")
    );
}

#[test]
fn physical_bom_crlf_prefix_and_suffix_never_shift_written_name_authority() {
    let mut source = b"\xef\xbb\xbf\r\n".to_vec();
    source.extend_from_slice(include_bytes!("../fixtures/slang/primitives.slang"));
    source.extend_from_slice(b" \r\n");
    let result = output(&source);
    function(&result, &source, "adjust");
}

#[test]
fn overloads_and_nested_function_owners_cannot_manufacture_plain_target_authority() {
    for source in [
        b"float same(float x) { return x; }\nint same(int x) { return x; }\n".as_slice(),
        b"namespace Group { float nested(float x) { return x; } }\n".as_slice(),
    ] {
        let result = output(source);
        assert!(
            !result
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Function)
        );
        assert!(
            !result
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition)
        );
    }
}

#[test]
fn exact_identity_floor_and_retained_replay_preserve_native_backend_and_function_context() {
    let source = include_bytes!("../fixtures/slang/primitives.slang");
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
        assert!(demand > 1);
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
            ("slang.native_slang.file.module", 1),
            ("slang.native_slang.root_context.signature", 1),
            ("slang.native_slang.function_context.signature", 1),
            ("slang.function.declaration", 1),
            ("slang.name.definition", 1),
        ] {
            assert_eq!(
                parsed
                    .facts()
                    .iter()
                    .filter(|fact| fact.syntax_kind().as_str() == label)
                    .count(),
                count,
                "deferred={deferred} {label}"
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
        function(&replay, source, "adjust");
        let short = limits_with_syntax_records(demand - 1);
        let short = request(&fixture.snapshot, &fixture.source, CASE, &short);
        assert!(
            rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &short.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline()
            )
            .is_err()
        );
    }
}
