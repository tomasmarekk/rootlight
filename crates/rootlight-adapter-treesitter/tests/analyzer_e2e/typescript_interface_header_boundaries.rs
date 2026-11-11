//! TypeScript Interface headers stay mandatory, physical and source-owned.
//! These controls verify written header captures without granting type
//! resolution, compiler declaration merging or runtime implementation certainty.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFactKind, execute_parse};
use rootlight_ir::{FactRef, LexicalEvidenceKind, NormalizedIrDocument};

const CASE: LanguageCase = LanguageCase {
    path: "types/test/interface-boundaries.ts",
    generated: false,
    ..CASES[5]
};
const HEADER: &str = "interface View<T> extends Base<T>";
const SOURCE: &str = "interface View<T> extends Base<T> { value: T; callback: (input: T) => T; }\n";
const LABEL: &str = "typescript.interface_header.signature";

fn physical(source: &str, offset: usize, utf16: bool) -> u64 {
    u64::try_from(if utf16 {
        2 + source[..offset].encode_utf16().count() * 2
    } else {
        offset
    })
    .unwrap()
}

fn span(fixture: &Fixture, source: &str, start: usize, end: usize, utf16: bool) -> SourceSpan {
    SourceSpan::new(
        fixture.source.span().file(),
        physical(source, start, utf16),
        physical(source, end, utf16),
    )
    .unwrap()
}

fn definition(
    document: &NormalizedIrDocument,
    selected: SourceSpan,
) -> &rootlight_ir::EntityRecord {
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == selected)
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 1, "one exact physical written name");
    assert_eq!(
        sites[0].source.content_hash(),
        document.files[0].content_hash
    );
    let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
        panic!("written name retains its own entity")
    };
    document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap()
}

fn own_header(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    source: &str,
    name: &str,
    header: &str,
    utf16: bool,
) -> SymbolId {
    let start = source.find(header).unwrap();
    let name_start = start + header.find(name).unwrap();
    let selected = span(fixture, source, start, start + header.len(), utf16);
    let declaration = span(fixture, source, start, source.trim_end().len(), utf16);
    let natives = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.interface.declaration"
                && fact.span() == declaration
        })
        .collect::<Vec<_>>();
    assert_eq!(natives.len(), 1);
    let captures = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == LABEL
                && fact.span() == selected
        })
        .collect::<Vec<_>>();
    assert_eq!(
        captures.len(),
        1,
        "exact dedicated native header survives this partition"
    );
    assert_eq!(
        captures[0].parent(),
        Some(natives[0].local_id()),
        "header is owned by the native Interface"
    );
    let document = output.document();
    validate_ir_document(document, limits().ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(
        document.files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    assert_eq!(
        document.files[0].content_hash,
        fixture.source.content_hash()
    );
    let entity = definition(
        document,
        span(fixture, source, name_start, name_start + name.len(), utf16),
    );
    assert_eq!(entity.kind, EntityKind::Interface);
    assert_eq!(entity.canonical_name, name);
    let owned = entity.evidence.source.as_ref().unwrap();
    assert_eq!(owned.span(), declaration);
    assert_eq!(owned.content_hash(), fixture.source.content_hash());
    let signatures = document
        .extensions
        .iter()
        .filter(|e| e.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            if lexical.kind() != LexicalEvidenceKind::Signature
                || lexical.subject() != FactRef::Entity(entity.id)
            {
                return None;
            }
            assert!(!lexical.is_truncated());
            assert_eq!(lexical.text(), header);
            assert_eq!(
                lexical.complete_text_hash(),
                content_hash(header.as_bytes())
            );
            let evidence = envelope.evidence.source.as_ref().unwrap();
            assert_eq!(evidence.span(), selected);
            assert_eq!(evidence.repository(), fixture.source.repository());
            assert_eq!(evidence.generation(), fixture.source.generation());
            assert_eq!(evidence.content_hash(), fixture.source.content_hash());
            Some(evidence.clone())
        })
        .collect::<Vec<_>>();
    assert_eq!(signatures.len(), 1);
    assert!(document.skipped_regions.iter().all(|gap| gap.detail
        != "signature-capture-unavailable"
        || gap.source.span() != declaration));
    entity.id
}

fn frame(fixture: &Fixture, encoding: EncodingId) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let budget = limits();
    let input = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(CASE),
        encoding,
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        &budget,
    )
    .unwrap()
    .with_generated_status(false);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, CASE),
        &input,
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    (parsed, output)
}

#[test]
fn interface_header_is_required_at_native_and_retained_artifact_boundaries() {
    let source = format!(
        "export {HEADER} {{ /* optional clipping evidence */ value: T; callback: (input: T) => T; }}\n"
    );
    let native = Arc::new(provider());
    let frontend = analyzer(&native, CASE);
    let fixture = Fixture::new(CASE, source.as_bytes());
    let wide = limits();
    let input = request(&fixture.snapshot, &fixture.source, CASE, &wide);
    let required = native
        .required_syntax_fact_count(&input.to_parse_request(), &deadline())
        .unwrap();
    assert!(required > 1);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let (full, artifact) = frontend
        .analyze_and_capture(
            &input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let expected = own_header(&fixture, &parsed, &full, &source, "View", HEADER, false);
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    assert!(artifact.syntax_fact_count() > required);
    let exact = limits_with_syntax_records(required);
    let exact_input = request(&fixture.snapshot, &fixture.source, CASE, &exact);
    assert_eq!(
        native
            .required_syntax_fact_count(&exact_input.to_parse_request(), &deadline())
            .unwrap(),
        required
    );
    let exact_parse = execute_parse(
        native.as_ref(),
        &exact_input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let (bounded, retained) = frontend
        .analyze_and_capture(
            &exact_input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        retained.required_syntax_fact_count(&deadline()).unwrap(),
        required,
        "retained preflight agrees with native mandatory demand"
    );
    assert_eq!(retained.syntax_fact_count(), required);
    for observed in [&parsed, &exact_parse] {
        assert_eq!(
            observed
                .facts()
                .iter()
                .filter(|fact| fact.kind() == SyntaxFactKind::Signature
                    && fact.syntax_kind().as_str()
                        == "typescript.export_named_declaration.signature")
                .count(),
            1,
            "separate export metadata is required alongside the Interface header"
        );
    }
    assert!(
        bounded
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-extraction-limit")
    );
    assert_eq!(
        own_header(
            &fixture,
            &exact_parse,
            &bounded,
            &source,
            "View",
            HEADER,
            false
        ),
        expected
    );
    let replay = frontend
        .analyze_from_artifact(
            &exact_input,
            &retained,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(replay.document(), bounded.document());
    let successor = fixture.next_generation();
    let rebound_input = request(&successor.snapshot, &successor.source, CASE, &exact);
    let rebound = frontend
        .analyze_from_artifact(
            &rebound_input,
            &retained,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        own_header(
            &successor,
            &exact_parse,
            &rebound,
            &source,
            "View",
            HEADER,
            false
        ),
        expected
    );
    assert_eq!(
        rebound.document(),
        analyze(&frontend, &rebound_input, &ExtensionSupport::default()).document()
    );
    let short = limits_with_syntax_records(required - 1);
    let short_input = request(&fixture.snapshot, &fixture.source, CASE, &short);
    assert_eq!(
        native
            .required_syntax_fact_count(&short_input.to_parse_request(), &deadline())
            .unwrap(),
        required
    );
    assert!(
        matches!(execute_parse(native.as_ref(), &short_input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback, &deadline()),
        Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit }))
        if observed == required && limit == required - 1)
    );
    assert!(
        matches!(frontend.prepare_artifact(&short_input, &deadline()),
        Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit }))
        if observed == required && limit == required - 1)
    );
    let cancelled = Cancellation::new();
    assert!(cancelled.cancel(CancellationReason::ClientRequest));
    assert!(
        native
            .required_syntax_fact_count(&input.to_parse_request(), &cancelled)
            .is_err()
    );
    assert!(
        frontend
            .analyze_from_artifact(
                &exact_input,
                &retained,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &cancelled
            )
            .is_err()
    );
    assert_eq!(native.stats().checked_out_parsers, 0);
    let healthy_parse = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let healthy = analyze(&frontend, &input, &ExtensionSupport::default());
    assert_eq!(
        own_header(
            &fixture,
            &healthy_parse,
            &healthy,
            &source,
            "View",
            HEADER,
            false
        ),
        expected
    );
    assert_eq!(fixture.snapshot.content(), source.as_bytes());
}

#[test]
fn utf16_interface_headers_keep_raw_physical_sources_and_decoded_text_hashes() {
    let source = "// \u{394}\u{1f642}\r\nexport interface View<T extends { marker: \"\u{96ea}\" }> { value: T; }\r\n";
    let header = "interface View<T extends { marker: \"\u{96ea}\" }>";
    for (encoding, little) in [("utf-16le", true), ("utf-16be", false)] {
        let mut raw = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for unit in source.encode_utf16() {
            raw.extend_from_slice(&if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        let fixture = Fixture::new(CASE, &raw);
        let (parsed, output) = frame(&fixture, EncodingId::new(encoding).unwrap());
        own_header(&fixture, &parsed, &output, source, "View", header, true);
        assert_eq!(output.document().files[0].encoding, encoding);
        assert_eq!(output.document().files[0].byte_length, raw.len() as u64);
        assert_eq!(output.document().files[0].content_hash, content_hash(&raw));
        assert_eq!(fixture.snapshot.content(), raw);
        let start = source.find(header).unwrap();
        let selected = span(&fixture, source, start, start + header.len(), true);
        let bytes = &raw[usize::try_from(selected.start_byte()).unwrap()
            ..usize::try_from(selected.end_byte()).unwrap()];
        let expected = header
            .encode_utf16()
            .flat_map(|unit| {
                if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(bytes, expected);
        assert_ne!(content_hash(bytes), content_hash(header.as_bytes()));
        let name_start = source.find("View").unwrap();
        let name_span = span(&fixture, source, name_start, name_start + 4, true);
        let site = output
            .document()
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::Definition && site.source.span() == name_span)
            .unwrap();
        assert_eq!(site.syntactic_text_hash, content_hash(b"View"));
        assert_eq!(site.source.content_hash(), content_hash(&raw));
    }
}

#[test]
fn interface_header_admission_keeps_simple_ambient_recovery_and_duplicate_boundaries() {
    for (name, prefix) in [("Plain", ""), ("Ambient", "declare ")] {
        let header = format!("interface {name}");
        let source = format!("{prefix}{header} {{ value: string; }}\n");
        let fixture = Fixture::new(CASE, source.as_bytes());
        let (parsed, output) = frame(&fixture, EncodingId::utf8());
        own_header(&fixture, &parsed, &output, &source, name, &header, false);
    }
    for broken in [
        "interface { value: string; }\n",
        "interface MissingBody\n",
        "interface Broken { value: ; }\n",
    ] {
        let fixture = Fixture::new(CASE, broken.as_bytes());
        let (parsed, output) = frame(&fixture, EncodingId::utf8());
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.reason == SkippedRegionReason::ParseError)
        );
        assert!(
            !parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Signature
                    && fact.syntax_kind().as_str() == LABEL),
            "missing or recovered owner cannot certify a complete header"
        );
    }
    let mixed = "interface Broken { value: ; }\ninterface Healthy { safe: string; }\n";
    let fixture = Fixture::new(CASE, mixed.as_bytes());
    let (parsed, output) = frame(&fixture, EncodingId::utf8());
    own_header(
        &fixture,
        &parsed,
        &output,
        mixed,
        "Healthy",
        "interface Healthy",
        false,
    );
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Field && e.canonical_name == "value")
    );
    let duplicated =
        "{ interface Duplicate { left: string; } }\n{ interface Duplicate { right: number; } }\n";
    let fixture = Fixture::new(CASE, duplicated.as_bytes());
    let (parsed, output) = frame(&fixture, EncodingId::utf8());
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.interface.declaration"
        })
        .map(|fact| fact.span())
        .collect::<BTreeSet<_>>();
    assert_eq!(declarations.len(), 2);
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Interface && e.canonical_name == "Duplicate"),
        "disjoint unnamed scopes do not invent a shared Interface owner"
    );
    assert_eq!(
        output
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "stable-scope-identity-unavailable"
                && declarations.contains(&gap.source.span()))
            .count(),
        2
    );
}

#[test]
fn interface_header_edits_change_identity_while_body_only_edits_preserve_it() {
    let fixture = Fixture::new(CASE, SOURCE.as_bytes());
    let (parsed, output) = frame(&fixture, EncodingId::utf8());
    let original = own_header(&fixture, &parsed, &output, SOURCE, "View", HEADER, false);
    let body_edit = format!("{HEADER} {{ other: T; }}\n");
    let rewritten = fixture.rewrite(body_edit.as_bytes());
    let (body_parsed, body_output) = frame(&rewritten, EncodingId::utf8());
    assert_eq!(
        own_header(
            &rewritten,
            &body_parsed,
            &body_output,
            &body_edit,
            "View",
            HEADER,
            false
        ),
        original
    );
    assert_ne!(
        fixture.source.content_hash(),
        rewritten.source.content_hash()
    );
    let changed_header = "interface View<T> extends Other<T>";
    let edited = format!("{changed_header} {{ value: T; callback: (input: T) => T; }}\n");
    let header_fixture = Fixture::new(CASE, edited.as_bytes());
    let (header_parsed, header_output) = frame(&header_fixture, EncodingId::utf8());
    let next = own_header(
        &header_fixture,
        &header_parsed,
        &header_output,
        &edited,
        "View",
        changed_header,
        false,
    );
    assert_ne!(
        original, next,
        "header is part of the durable Interface identity discriminator"
    );
    assert!(
        !header_output
            .document()
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
}
