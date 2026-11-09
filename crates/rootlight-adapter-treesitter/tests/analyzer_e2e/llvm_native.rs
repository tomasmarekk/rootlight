//! Actual LLVM parsing and lowering keep written owners and conservative gaps.
//! None of these tests executes LLVM code or treats IR metadata as a source owner.

use super::*;

const CASE: LanguageCase = LanguageCase {
    name: "llvm",
    path: "written.ll",
    frontend: "tree-sitter-llvm-1.1.0",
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
    for occurrence in &result.document().occurrences {
        let span = occurrence.source.span();
        let raw = &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        assert_eq!(occurrence.source.content_hash(), content_hash(source));
        assert_eq!(occurrence.syntactic_text_hash, content_hash(raw));
    }
    assert!(
        result
            .document()
            .entities
            .iter()
            .all(|entity| entity.language == "llvm")
    );
    assert!(
        result
            .document()
            .relations
            .iter()
            .all(|relation| relation.predicate == RelationPredicate::Contains)
    );
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
    for domain in [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ] {
        assert!(result.document().skipped_regions.iter().any(|gap| gap.domain == domain && gap.detail == "llvm-ir-ssa-control-flow-calls-types-linkage-attributes-and-metadata-unavailable"));
    }
    result
}

fn written(result: &AnalysisOutput, source: &[u8], name: &str, role: OccurrenceRole) -> SymbolId {
    let matches: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
        .collect();
    assert_eq!(matches.len(), 1, "one written function {name}");
    let entity = matches[0];
    let occurrences: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|site| site.target == OccurrenceTarget::Resolved { symbol: entity.id })
        .collect();
    assert_eq!(occurrences.len(), 1);
    assert_eq!(occurrences[0].role, role);
    let span = occurrences[0].source.span();
    assert_eq!(
        &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()],
        name.as_bytes()
    );
    assert!(
        result
            .document()
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Contains
                && edge.object == RelationEndpoint::Entity(entity.id))
    );
    entity.id
}

#[test]
fn defined_and_external_functions_keep_distinct_written_occurrence_roles() {
    let source = b"declare i32 @external(ptr)\ndefine i32 @entry(ptr %p) {\nentry:\n %result = call i32 @external(ptr %p)\n ret i32 %result\n}\n";
    let result = output(source);
    assert_ne!(
        written(&result, source, "@entry", OccurrenceRole::Definition),
        written(&result, source, "@external", OccurrenceRole::Declaration)
    );
    assert_eq!(
        result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .count(),
        2
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| matches!(entity.kind, EntityKind::Parameter | EntityKind::Variable))
    );
    assert!(!result.document().occurrences.iter().any(|site| matches!(
        site.role,
        OccurrenceRole::CallSite | OccurrenceRole::Read | OccurrenceRole::Write
    )));
}

#[test]
fn typed_pointers_and_quoted_numeric_globals_retain_exact_names() {
    let source = b"define i8* @\"written name\"(i8* %input) {\n ret i8* %input\n}\ndefine i32 @0() {\n ret i32 0\n}\n";
    let result = output(source);
    assert_ne!(
        written(
            &result,
            source,
            "@\"written name\"",
            OccurrenceRole::Definition
        ),
        written(&result, source, "@0", OccurrenceRole::Definition)
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "%input" || entity.canonical_name == "%0")
    );
}

#[test]
fn comment_string_and_metadata_decoys_never_become_functions() {
    let source = b"; define i32 @comment_decoy() { ret i32 0 }\n@text = private constant [27 x i8] c\"define i32 @string_decoy()\\00\"\ndefine i32 @real() {\n ret i32 0\n}\n!0 = !{!\"define i32 @metadata_decoy()\"}\n";
    let result = output(source);
    written(&result, source, "@real", OccurrenceRole::Definition);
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
            .any(|entity| entity.canonical_name.contains("decoy"))
    );
}

#[test]
fn duplicate_global_owners_and_malformed_modules_decline_written_identity() {
    for source in [
        b"declare i32 @same()\ndefine i32 @same() { ret i32 0 }\n".as_slice(),
        b"define i32 @broken( {\n ret i32 0\n".as_slice(),
    ] {
        let result = output(source);
        assert!(
            !result
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Function)
        );
        assert!(!result.document().occurrences.iter().any(|site| matches!(
            site.role,
            OccurrenceRole::Definition | OccurrenceRole::Declaration
        )));
    }
}

#[test]
fn unsupported_global_types_and_storage_do_not_use_portable_entity_fallback() {
    let result = output(b"%Box = type { i32 }\n@counter = global i32 0\n");
    assert!(!result.document().entities.iter().any(|entity| matches!(
        entity.kind,
        EntityKind::Struct
            | EntityKind::TypeAlias
            | EntityKind::Variable
            | EntityKind::Constant
            | EntityKind::Function
    )));
}

#[test]
fn bom_crlf_and_unicode_names_keep_raw_source_coordinates() {
    let source = "\u{feff}define i32 @\"λ name\"() {\r\n ret i32 0\r\n}\r\n".as_bytes();
    let result = output(source);
    written(&result, source, "@\"λ name\"", OccurrenceRole::Definition);
}

#[test]
fn utf16_native_view_keeps_definition_evidence_in_original_byte_coordinates() {
    let mut raw = vec![0xff, 0xfe];
    for unit in "define i32 @entry() {\r\n ret i32 0\r\n}\r\n".encode_utf16() {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    let fixture = Fixture::new(CASE, &raw);
    let native = Arc::new(provider());
    let budget = limits();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(CASE),
        EncodingId::new("utf-16le").unwrap(),
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        &budget,
    )
    .unwrap()
    .with_generated_status(CASE.generated);
    let result = analyze(
        &analyzer(&native, CASE),
        &request,
        &ExtensionSupport::default(),
    );
    validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    let entity = result
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "@entry")
        .unwrap();
    let site = result
        .document()
        .occurrences
        .iter()
        .find(|site| site.target == OccurrenceTarget::Resolved { symbol: entity.id })
        .unwrap();
    assert_eq!(site.role, OccurrenceRole::Definition);
    let span = site.source.span();
    let written = &raw
        [usize::try_from(span.start_byte()).unwrap()..usize::try_from(span.end_byte()).unwrap()];
    let expected: Vec<_> = "@entry".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(written, expected);
    assert_eq!(site.syntactic_text_hash, content_hash(b"@entry"));
    assert_ne!(site.syntactic_text_hash, content_hash(written));
    assert_eq!(site.source.content_hash(), content_hash(&raw));
}

#[test]
fn public_included_ranges_cannot_hide_a_competing_llvm_owner() {
    let source = b"declare i32 @same()\ndefine i32 @same() { ret i32 0 }\n";
    let fixture = Fixture::new(CASE, source);
    let start = source
        .windows(b"define".len())
        .position(|part| part == b"define")
        .unwrap();
    let budget = limits();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(CASE),
        EncodingId::utf8(),
        vec![IncludedRange::new(
            SourceSpan::new(
                fixture.source.span().file(),
                u64::try_from(start).unwrap(),
                u64::try_from(source.len()).unwrap(),
            )
            .unwrap(),
            language(CASE),
        )],
        AnalysisTier::TierD,
        build_context(),
        &budget,
    )
    .unwrap();
    assert!(matches!(
        rootlight_adapter_sdk::execute_parse(
            &provider(),
            &request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        ),
        Err(AdapterError::RejectedRequest(
            rootlight_adapter_sdk::RequestError::EmbeddedRangesUnsupported
        ))
    ));
}
