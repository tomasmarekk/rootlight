//! JavaScript snapshot routing preserves physical files and opaque string bodies.
//! Snapshot headers select a parser; authored template substitutions retain the
//! ordinary JavaScript contract without evaluating generated snapshot contents.

use super::*;

const COMPILE_SCRIPT: &[u8] = include_bytes!(
    "../../../rootlight-discovery/tests/fixtures/javascript_snapshots/compileScript.spec.ts.snap"
);
const CSS_VARS: &[u8] = include_bytes!(
    "../../../rootlight-discovery/tests/fixtures/javascript_snapshots/cssVars.spec.ts.snap"
);
const COMPILE_PATH: &str = "packages/compiler-sfc/test/__snapshots__/compileScript.spec.ts.snap";
const CSS_PATH: &str = "packages/compiler-sfc/test/__snapshots__/cssVars.spec.ts.snap";
const WRITTEN: &str = concat!(
    "// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html\r\n",
    "// \u{1f310}\r\n",
    r"exports[`escaped \` name`] = `export default function donated() { ignoredCall(); }",
    "\r\n",
    r"import { donatedImport } from './donated'; \${escapedCall()} and \`opaque\``;",
    "\r\n",
    "exports[`written`] = `${writtenCall()}`;\r\n",
);

fn case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        ..*CASES.iter().find(|case| case.name == "javascript").unwrap()
    }
}

fn native() -> Arc<TreeSitterProvider> {
    Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    )
}

fn input<'a>(
    fixture: &'a Fixture,
    case: LanguageCase,
    encoding: EncodingId,
    ranges: Vec<IncludedRange>,
    budget: &'a AnalysisLimits,
) -> AnalysisRequest<'a> {
    AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(case),
        encoding,
        ranges,
        AnalysisTier::TierD,
        build_context(),
        budget,
    )
    .unwrap()
    .with_generated_status(false)
}

fn execute(case: LanguageCase, bytes: &[u8], encoding: EncodingId) -> (Fixture, AnalysisOutput) {
    let fixture = Fixture::new(case, bytes);
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let output = analyze(
        &analyzer(&native(), case),
        &input(&fixture, case, encoding, Vec::new(), &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    physical_source(&output, &fixture, case, bytes);
    (fixture, output)
}

fn physical_source(output: &AnalysisOutput, fixture: &Fixture, case: LanguageCase, bytes: &[u8]) {
    let document = output.document();
    assert_eq!(document.files.len(), 1);
    let file = &document.files[0];
    assert_eq!(file.id, fixture.source.span().file());
    assert_eq!(file.path, case.path);
    assert_eq!(file.language, "javascript");
    assert_eq!(file.byte_length, u64::try_from(bytes.len()).unwrap());
    assert_eq!(file.content_hash, content_hash(bytes));
    assert_eq!(file.evidence.source.as_ref(), Some(&fixture.source));
    let modules = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Module)
        .collect::<Vec<_>>();
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0].canonical_name, case.path);
    assert_eq!(modules[0].language, "javascript");
    assert_eq!(
        modules[0].flags,
        vec![EntityFlag::Test, EntityFlag::Synthetic]
    );
    let module_source = modules[0].evidence.source.as_ref().unwrap();
    for source in
        std::iter::once(module_source).chain(document.occurrences.iter().map(|site| &site.source))
    {
        assert_eq!(source.repository(), fixture.source.repository());
        assert_eq!(source.generation(), fixture.source.generation());
        assert_eq!(source.span().file(), fixture.source.span().file());
        assert_eq!(source.content_hash(), content_hash(bytes));
        assert!(source.span().end_byte() <= u64::try_from(bytes.len()).unwrap());
    }
}

fn no_donated_definitions(output: &AnalysisOutput) {
    let document = output.document();
    assert!(
        document
            .entities
            .iter()
            .all(|entity| entity.kind == EntityKind::Module),
        "opaque snapshot contents must not donate declarations: {:?}",
        document.entities
    );
    assert!(!document.occurrences.iter().any(|site| matches!(
        site.role,
        OccurrenceRole::Definition | OccurrenceRole::ImportUse
    )));
    assert!(!document.relations.iter().any(|edge| matches!(
        edge.predicate,
        RelationPredicate::Calls
            | RelationPredicate::DispatchCandidate
            | RelationPredicate::Imports
            | RelationPredicate::Exports
    )));
}

fn written_call(output: &AnalysisOutput, start: u64, end: u64) {
    let calls = output
        .document()
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite)
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 1, "only the authored interpolation is a call");
    assert_eq!(calls[0].source.span().start_byte(), start);
    assert_eq!(calls[0].source.span().end_byte(), end);
    assert!(matches!(
        calls[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
}

#[test]
fn vue_original_snapshots_keep_physical_source_and_opaque_generated_bodies() {
    assert!(COMPILE_SCRIPT.windows(2).any(|bytes| bytes == b"\\`"));
    for (path, bytes, length) in [
        (COMPILE_PATH, COMPILE_SCRIPT, 21_369),
        (CSS_PATH, CSS_VARS, 4_656),
    ] {
        assert_eq!(bytes.len(), length);
        assert!(bytes.starts_with(b"// Vitest Snapshot v1, "));
        assert!(bytes.windows(14).any(|bytes| bytes == b"export default"));
        assert!(bytes.windows(7).any(|bytes| bytes == b"import "));
        assert!(bytes.iter().enumerate().all(|(at, byte)| {
            *byte != b'\n' || at.checked_sub(1).is_some_and(|at| bytes[at] == b'\r')
        }));
        let (fixture, output) = execute(case(path), bytes, EncodingId::utf8());
        assert_eq!(fixture.snapshot.content(), bytes);
        no_donated_definitions(&output);
        assert!(
            output
                .document()
                .occurrences
                .iter()
                .all(|site| { site.role != OccurrenceRole::CallSite })
        );
        assert!(
            !output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| { gap.reason == SkippedRegionReason::ParseError })
        );
    }
}

#[test]
fn escaped_backticks_and_substitutions_stay_opaque_while_written_interpolation_is_analyzed() {
    let (_, output) = execute(case(COMPILE_PATH), WRITTEN.as_bytes(), EncodingId::utf8());
    no_donated_definitions(&output);
    let start = u64::try_from(WRITTEN.find("writtenCall").unwrap()).unwrap();
    written_call(&output, start, start + 11);
    assert!(
        !output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| { gap.reason == SkippedRegionReason::ParseError })
    );
}

#[test]
fn snapshot_header_does_not_hide_malformed_tail_recovery() {
    let mut bytes = CSS_VARS.to_vec();
    bytes.extend_from_slice(b"\r\nexports[`broken`] = `unterminated\r\n");
    let (_, output) = execute(case(CSS_PATH), &bytes, EncodingId::utf8());
    assert!(output.document().diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "syntax-error-recovery"
            && diagnostic.coverage_effect == CoverageStatus::Unknown
    }));
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| { gap.reason == SkippedRegionReason::ParseError })
    );
    assert_eq!(output.report().coverage().status(), CoverageStatus::Unknown);
}

#[test]
fn bom_and_both_utf16_orders_keep_written_call_on_physical_bytes() {
    let mut utf8 = b"\xef\xbb\xbf".to_vec();
    utf8.extend_from_slice(WRITTEN.as_bytes());
    let mut little = vec![0xff, 0xfe];
    let mut big = vec![0xfe, 0xff];
    for unit in WRITTEN.encode_utf16() {
        little.extend_from_slice(&unit.to_le_bytes());
        big.extend_from_slice(&unit.to_be_bytes());
    }
    let logical = WRITTEN.find("writtenCall").unwrap();
    for (bytes, encoding, utf16) in [
        (utf8, "utf-8", false),
        (little, "utf-16le", true),
        (big, "utf-16be", true),
    ] {
        let physical = |at| {
            u64::try_from(if utf16 {
                2 + WRITTEN[..at].encode_utf16().count() * 2
            } else {
                3 + at
            })
            .unwrap()
        };
        let (_, output) = execute(
            case(COMPILE_PATH),
            &bytes,
            EncodingId::new(encoding).unwrap(),
        );
        no_donated_definitions(&output);
        written_call(&output, physical(logical), physical(logical + 11));
        assert_eq!(output.document().files[0].encoding, encoding);
    }
}

#[test]
fn included_ranges_exclude_authored_decoys_without_decoding_snapshot_strings() {
    let prefix = "function excluded() { excludedCall(); }\r\n";
    let source = format!("{prefix}{WRITTEN}");
    let case = case(COMPILE_PATH);
    let fixture = Fixture::new(case, source.as_bytes());
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let range = IncludedRange::new(
        SourceSpan::new(
            fixture.source.span().file(),
            u64::try_from(prefix.len()).unwrap(),
            u64::try_from(source.len()).unwrap(),
        )
        .unwrap(),
        language(case),
    );
    let output = analyze(
        &analyzer(&native(), case),
        &input(&fixture, case, EncodingId::utf8(), vec![range], &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    physical_source(&output, &fixture, case, source.as_bytes());
    no_donated_definitions(&output);
    let start = u64::try_from(source.find("writtenCall").unwrap()).unwrap();
    written_call(&output, start, start + 11);
}

#[test]
fn snapshot_parse_work_limit_returns_typed_refusal_and_provider_recovers() {
    let case = case(COMPILE_PATH);
    let fixture = Fixture::new(case, COMPILE_SCRIPT);
    let base = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let bounded = AnalysisLimits::new(
        base.max_source_bytes(),
        2,
        base.max_syntax_depth(),
        base.max_embedded_ranges(),
        base.max_reported_memory_bytes(),
        base.syntax_stream().clone(),
        base.ir_stream().clone(),
        base.ir().clone(),
    )
    .unwrap();
    let provider = native();
    let analyzer = analyzer(&provider, case);
    let error = execute_analysis(
        &analyzer,
        &input(&fixture, case, EncodingId::utf8(), Vec::new(), &bounded),
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect_err("two native work units cannot commit a partial snapshot document");
    assert!(matches!(error, AdapterError::ProviderFailed { code }
        if code.as_str() == "syntax-node-parse-work-limit"));
    assert_eq!(provider.stats().checked_out_parsers, 0);

    let output = analyze(
        &analyzer,
        &input(&fixture, case, EncodingId::utf8(), Vec::new(), &base),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), base.ir(), &ExtensionSupport::default()).unwrap();
    physical_source(&output, &fixture, case, COMPILE_SCRIPT);
    no_donated_definitions(&output);
    assert!(!output.document().skipped_regions.iter().any(|gap| {
        matches!(
            gap.reason,
            SkippedRegionReason::ParseError | SkippedRegionReason::ResourceLimit
        )
    }));
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn cancelled_snapshot_analysis_returns_typed_cancellation() {
    let case = case(CSS_PATH);
    let fixture = Fixture::new(case, CSS_VARS);
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let stopped = Cancellation::new();
    assert!(stopped.cancel(CancellationReason::ClientRequest));
    assert!(matches!(
        execute_analysis(
            &analyzer(&native(), case),
            &input(&fixture, case, EncodingId::utf8(), Vec::new(), &budget),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &stopped,
        ),
        Err(AdapterError::Cancelled {
            reason: CancellationReason::ClientRequest
        })
    ));
}
