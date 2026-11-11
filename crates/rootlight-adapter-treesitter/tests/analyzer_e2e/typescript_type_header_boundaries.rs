//! Class and Enum headers retain physical ownership across admission and replay.
//! These controls distinguish authored headers from bodies, export metadata and
//! compiler-only member or declaration-merging semantics.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, FactRef, LexicalEvidenceKind};

const CLASS_LABEL: &str = "typescript.class_header.signature";
const ENUM_LABEL: &str = "typescript.enum_header.signature";

#[derive(Clone, Copy)]
struct Site<'a> {
    name: &'a str,
    header: &'a str,
    kind: EntityKind,
    declaration: &'static str,
    signature: &'static str,
}

fn case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..CASES[5]
    }
}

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

fn ancestors(parsed: &ParseOutput, fact: &SyntaxFact) -> Vec<u64> {
    let mut result = Vec::new();
    let mut next = fact.parent();
    while let Some(id) = next {
        assert!(result.len() < 64 && !result.contains(&id));
        result.push(id);
        next = parsed
            .facts()
            .iter()
            .find(|fact| fact.local_id() == id)
            .unwrap()
            .parent();
    }
    result
}

fn own_header(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    source: &str,
    site: Site<'_>,
    utf16: bool,
) -> SymbolId {
    let start = source.find(site.header).unwrap();
    let name_start = start + site.header.find(site.name).unwrap();
    let header = span(fixture, source, start, start + site.header.len(), utf16);
    let name = span(
        fixture,
        source,
        name_start,
        name_start + site.name.len(),
        utf16,
    );
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == site.declaration
                && fact.span().start_byte() == header.start_byte()
                && fact.span().end_byte() > header.end_byte()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        declarations.len(),
        1,
        "one native declaration owns this authored header"
    );
    let declaration = declarations[0];
    let captures = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == site.signature
                && fact.span() == header
                && ancestors(parsed, fact).contains(&declaration.local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(captures.len(), 1, "one exact dedicated own-header capture");
    let doc = output.document();
    validate_ir_document(doc, limits().ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(doc.files[0].evidence.source.as_ref(), Some(&fixture.source));
    assert_eq!(doc.files[0].content_hash, fixture.source.content_hash());
    let definitions = doc
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == name)
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1);
    assert_eq!(
        definitions[0].source.content_hash(),
        fixture.source.content_hash()
    );
    assert_eq!(
        definitions[0].syntactic_text_hash,
        content_hash(site.name.as_bytes())
    );
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("own name resolves to its type")
    };
    let entity = doc
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, site.kind);
    assert_eq!(entity.canonical_name, site.name);
    let owned = entity.evidence.source.as_ref().unwrap();
    assert_eq!(owned.span(), declaration.span());
    assert_eq!(owned.repository(), fixture.source.repository());
    assert_eq!(owned.generation(), fixture.source.generation());
    assert_eq!(owned.content_hash(), fixture.source.content_hash());
    let Some(ContainerRef::Entity(module_id)) = entity.container else {
        panic!("top-level type has its physical Module")
    };
    assert_eq!(definitions[0].enclosing, Some(module_id));
    let module = doc
        .entities
        .iter()
        .find(|entity| entity.id == module_id)
        .unwrap();
    assert_eq!(module.kind, EntityKind::Module);
    assert_eq!(module.evidence.source.as_ref(), Some(&fixture.source));
    let edges = doc
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(module_id)
                && edge.object == RelationEndpoint::Entity(entity.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].evidence.source.as_ref(), Some(owned));
    let signatures = doc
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
            assert_eq!(lexical.text(), site.header);
            assert_eq!(
                lexical.complete_text_hash(),
                content_hash(site.header.as_bytes())
            );
            let evidence = envelope.evidence.source.as_ref().unwrap();
            assert_eq!(evidence.span(), header);
            assert_eq!(evidence.repository(), fixture.source.repository());
            assert_eq!(evidence.generation(), fixture.source.generation());
            assert_eq!(evidence.content_hash(), fixture.source.content_hash());
            Some(evidence)
        })
        .collect::<Vec<_>>();
    assert_eq!(signatures.len(), 1);
    assert!(
        doc.skipped_regions
            .iter()
            .all(|gap| gap.detail != "signature-capture-unavailable"
                || gap.source.span() != declaration.span())
    );
    symbol
}

fn frame(
    fixture: &Fixture,
    selected: LanguageCase,
    encoding: EncodingId,
) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let budget = limits();
    let input = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(selected),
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
        &analyzer(&native, selected),
        &input,
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    (parsed, output)
}

#[test]
fn type_headers_follow_native_bodies_and_written_modifiers_across_dialects_and_edits() {
    let shapes = [
        (
            "Plain",
            "",
            "class Plain",
            " { method(value: number) { return value } };\n",
            EntityKind::Class,
            "typescript.class.declaration",
            CLASS_LABEL,
        ),
        (
            "Decorated",
            "",
            "@sealed({ note: \"}\" })\nabstract class Decorated<T extends { marker: string } = { marker: \"}\" }> extends mixin({ flag: \"}\" }) implements NS.Contract<T>",
            " { abstract method(value: T): T; }\n",
            EntityKind::Class,
            "typescript.abstract_class.declaration",
            CLASS_LABEL,
        ),
        (
            "Exported",
            "export ",
            "class Exported<T extends { marker: string } = { marker: \"}\" }> extends Base<T> implements NS.Contract<T>",
            " { method(value: T) { return value } }\n",
            EntityKind::Class,
            "typescript.class.declaration",
            CLASS_LABEL,
        ),
        (
            "Ambient",
            "declare ",
            "class Ambient",
            " { method(value: number): void; }\n",
            EntityKind::Class,
            "typescript.class.declaration",
            CLASS_LABEL,
        ),
        (
            "ConstMode",
            "export ",
            "const enum ConstMode",
            " { First = \"}\", Second = 2 }\n",
            EntityKind::Enum,
            "typescript.enum.declaration",
            ENUM_LABEL,
        ),
        (
            "PlainMode",
            "",
            "enum PlainMode",
            " { First = 1, Second = 2 }\n",
            EntityKind::Enum,
            "typescript.enum.declaration",
            ENUM_LABEL,
        ),
        (
            "AmbientMode",
            "declare ",
            "enum AmbientMode",
            " { First = 1 }\n",
            EntityKind::Enum,
            "typescript.enum.declaration",
            ENUM_LABEL,
        ),
    ];
    for path in [
        "types/test/type-boundaries.ts",
        "types/test/type-boundaries.tsx",
    ] {
        let selected = case(path);
        for (name, prefix, header, body, kind, declaration, signature) in shapes {
            let source = format!("{prefix}{header}{body}");
            let fixture = Fixture::new(selected, source.as_bytes());
            let (parsed, output) = frame(&fixture, selected, EncodingId::utf8());
            assert!(
                output
                    .document()
                    .diagnostics
                    .iter()
                    .all(|d| d.code != "syntax-error-recovery")
            );
            own_header(
                &fixture,
                &parsed,
                &output,
                &source,
                Site {
                    name,
                    header,
                    kind,
                    declaration,
                    signature,
                },
                false,
            );
            if prefix == "export " {
                assert!(
                    parsed
                        .facts()
                        .iter()
                        .any(|fact| fact.kind() == SyntaxFactKind::Signature
                            && fact.syntax_kind().as_str()
                                == "typescript.export_named_declaration.signature"
                            && fact.span().start_byte() == u64::try_from(prefix.len()).unwrap()
                            && fact.span().end_byte()
                                > u64::try_from(prefix.len() + header.len()).unwrap())
                );
            }
        }
        for (name, header, changed_header, body, edited_body, kind, declaration, signature) in [
            (
                "View",
                "class View extends Base",
                "class View extends Other",
                " { method(value: number) { return value } }\n",
                " { method(value: number) { return 1 } }\n",
                EntityKind::Class,
                "typescript.class.declaration",
                CLASS_LABEL,
            ),
            (
                "Mode",
                "const enum Mode",
                "enum Mode",
                " { First = 1 }\n",
                " { First = 2, Second = 3 }\n",
                EntityKind::Enum,
                "typescript.enum.declaration",
                ENUM_LABEL,
            ),
        ] {
            let source = format!("{header}{body}");
            let fixture = Fixture::new(selected, source.as_bytes());
            let site = Site {
                name,
                header,
                kind,
                declaration,
                signature,
            };
            let (parsed, output) = frame(&fixture, selected, EncodingId::utf8());
            let id = own_header(&fixture, &parsed, &output, &source, site, false);
            let changed = format!("{header}{edited_body}");
            let rewritten = fixture.rewrite(changed.as_bytes());
            let (after_parse, after) = frame(&rewritten, selected, EncodingId::utf8());
            assert_eq!(
                own_header(&rewritten, &after_parse, &after, &changed, site, false),
                id
            );
            assert_ne!(
                fixture.source.content_hash(),
                rewritten.source.content_hash()
            );
            let changed = format!("{changed_header}{body}");
            let rewritten = fixture.rewrite(changed.as_bytes());
            let (after_parse, after) = frame(&rewritten, selected, EncodingId::utf8());
            assert_ne!(
                own_header(
                    &rewritten,
                    &after_parse,
                    &after,
                    &changed,
                    Site {
                        header: changed_header,
                        ..site
                    },
                    false
                ),
                id
            );
        }
    }
}

#[test]
fn class_and_enum_headers_are_required_in_native_and_retained_artifact_partitions() {
    let selected = case("types/test/type-budget.ts");
    let source = "export class BudgetClass<T> extends Base<T> { /* optional comment */ method(value: T) { return value } }\nexport const enum BudgetMode { /* optional comment */ First = 1, Second = 2 }\n";
    let sites = [
        Site {
            name: "BudgetClass",
            header: "class BudgetClass<T> extends Base<T>",
            kind: EntityKind::Class,
            declaration: "typescript.class.declaration",
            signature: CLASS_LABEL,
        },
        Site {
            name: "BudgetMode",
            header: "const enum BudgetMode",
            kind: EntityKind::Enum,
            declaration: "typescript.enum.declaration",
            signature: ENUM_LABEL,
        },
    ];
    let native = Arc::new(provider());
    let frontend = analyzer(&native, selected);
    let fixture = Fixture::new(selected, source.as_bytes());
    let wide = limits();
    let input = request(&fixture.snapshot, &fixture.source, selected, &wide);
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
    let ids = sites.map(|site| own_header(&fixture, &parsed, &full, source, site, false));
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    assert!(artifact.syntax_fact_count() > required);
    let exact = limits_with_syntax_records(required);
    let exact_input = request(&fixture.snapshot, &fixture.source, selected, &exact);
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
        required
    );
    assert_eq!(retained.syntax_fact_count(), required);
    assert_eq!(
        sites.map(|site| own_header(&fixture, &exact_parse, &bounded, source, site, false)),
        ids
    );
    for observed in [&parsed, &exact_parse] {
        assert_eq!(
            observed
                .facts()
                .iter()
                .filter(|fact| fact.kind() == SyntaxFactKind::Signature
                    && fact.syntax_kind().as_str()
                        == "typescript.export_named_declaration.signature")
                .count(),
            2
        );
    }
    assert!(
        bounded
            .document()
            .diagnostics
            .iter()
            .any(|d| d.code == "syntax-extraction-limit")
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
    let rebound_input = request(&successor.snapshot, &successor.source, selected, &exact);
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
        sites.map(|site| own_header(&successor, &exact_parse, &rebound, source, site, false)),
        ids
    );
    assert_eq!(
        rebound.document(),
        analyze(&frontend, &rebound_input, &ExtensionSupport::default()).document()
    );
    let short = limits_with_syntax_records(required.checked_sub(1).unwrap());
    let short_input = request(&fixture.snapshot, &fixture.source, selected, &short);
    assert_eq!(
        native
            .required_syntax_fact_count(&short_input.to_parse_request(), &deadline())
            .unwrap(),
        required
    );
    assert!(
        matches!(execute_parse(native.as_ref(), &short_input.to_parse_request(), MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback, &deadline()),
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
        sites.map(|site| own_header(&fixture, &healthy_parse, &healthy, source, site, false)),
        ids
    );
    assert_eq!(fixture.snapshot.content(), source.as_bytes());
}

#[test]
fn utf16_type_headers_keep_physical_sources_and_decoded_lexical_hashes() {
    let selected = case("types/test/type-encoded.ts");
    let source = "// \u{394}\u{1f642}\r\nexport class View<T extends { marker: \"\u{96ea}\" }> { method(value: T) { return value } }\r\nexport const enum Mode { First = \"\u{96ea}\" }\r\n";
    let sites = [
        Site {
            name: "View",
            header: "class View<T extends { marker: \"\u{96ea}\" }>",
            kind: EntityKind::Class,
            declaration: "typescript.class.declaration",
            signature: CLASS_LABEL,
        },
        Site {
            name: "Mode",
            header: "const enum Mode",
            kind: EntityKind::Enum,
            declaration: "typescript.enum.declaration",
            signature: ENUM_LABEL,
        },
    ];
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
        let fixture = Fixture::new(selected, &raw);
        let (parsed, output) = frame(&fixture, selected, EncodingId::new(encoding).unwrap());
        assert_eq!(output.document().files[0].encoding, encoding);
        assert_eq!(
            output.document().files[0].byte_length,
            u64::try_from(raw.len()).unwrap()
        );
        assert_eq!(output.document().files[0].content_hash, content_hash(&raw));
        assert_eq!(fixture.snapshot.content(), raw);
        for site in sites {
            own_header(&fixture, &parsed, &output, source, site, true);
            let start = source.find(site.header).unwrap();
            let selected = span(&fixture, source, start, start + site.header.len(), true);
            let physical_header = &raw[usize::try_from(selected.start_byte()).unwrap()
                ..usize::try_from(selected.end_byte()).unwrap()];
            let expected = site
                .header
                .encode_utf16()
                .flat_map(|unit| {
                    if little {
                        unit.to_le_bytes()
                    } else {
                        unit.to_be_bytes()
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(physical_header, expected);
            assert_ne!(
                content_hash(physical_header),
                content_hash(site.header.as_bytes())
            );
        }
    }
}

#[test]
fn type_header_admission_keeps_recovery_neighbors_and_unnamed_scope_collisions_separate() {
    let selected = case("types/test/type-recovery.ts");
    for broken in [
        "class {}\n",
        "class MissingBody\n",
        "class Broken { field: ; }\n",
        "enum { First = 1 }\n",
        "enum MissingBody\n",
        "enum Broken { First = , }\n",
    ] {
        let fixture = Fixture::new(selected, broken.as_bytes());
        let (parsed, _) = frame(&fixture, selected, EncodingId::utf8());
        assert!(
            !parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Signature
                    && matches!(fact.syntax_kind().as_str(), CLASS_LABEL | ENUM_LABEL)),
            "unnamed, missing or recovered owners cannot certify complete type headers"
        );
    }
    let mixed =
        "class Broken { field: ; }\nclass HealthyClass {}\nenum HealthyMode { First = 1 }\n";
    let fixture = Fixture::new(selected, mixed.as_bytes());
    let (parsed, output) = frame(&fixture, selected, EncodingId::utf8());
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.reason == SkippedRegionReason::ParseError)
    );
    for site in [
        Site {
            name: "HealthyClass",
            header: "class HealthyClass",
            kind: EntityKind::Class,
            declaration: "typescript.class.declaration",
            signature: CLASS_LABEL,
        },
        Site {
            name: "HealthyMode",
            header: "enum HealthyMode",
            kind: EntityKind::Enum,
            declaration: "typescript.enum.declaration",
            signature: ENUM_LABEL,
        },
    ] {
        own_header(&fixture, &parsed, &output, mixed, site, false);
    }
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Signature
                && matches!(fact.syntax_kind().as_str(), CLASS_LABEL | ENUM_LABEL))
            .count(),
        2
    );
    for (source, kind, declaration) in [
        (
            "{ class Duplicate {} }\n{ class Duplicate {} }\n",
            EntityKind::Class,
            "typescript.class.declaration",
        ),
        (
            "{ enum Duplicate { First = 1 } }\n{ enum Duplicate { Second = 2 } }\n",
            EntityKind::Enum,
            "typescript.enum.declaration",
        ),
    ] {
        let fixture = Fixture::new(selected, source.as_bytes());
        let (parsed, output) = frame(&fixture, selected, EncodingId::utf8());
        let declarations = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == declaration
            })
            .map(SyntaxFact::span)
            .collect::<BTreeSet<_>>();
        assert_eq!(declarations.len(), 2);
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|e| e.kind == kind && e.canonical_name == "Duplicate")
        );
        assert_eq!(
            output
                .document()
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == "stable-scope-identity-unavailable"
                    && declarations.contains(&gap.source.span()))
                .count(),
            2,
            "disjoint unnamed scopes do not invent a shared type owner"
        );
    }
}
