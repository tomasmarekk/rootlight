//! Written document ownership through the native block parser and validated IR.
//! Heading text remains authored source, not a renderer-specific fragment ID.

use super::*;

#[path = "markdown_turtle_identity.rs"]
mod turtle_identity;

#[test]
fn markdown_nushell_names_keep_separate_encoded_body_frames_without_binding_authority() {
    const BODY: &str = "def \"complete task\" [] { [] }\r\ndef \"launch task\" [ticket: string@\"complete task\"] { print $ticket }\r\n";
    let mut text = String::from("# Examples λ😀\r\n\r\n");
    let mut bodies = Vec::new();
    for _ in 0..2 {
        text.push_str("```nu\r\n");
        let start = text.len();
        text.push_str(BODY);
        bodies.push(start..text.len());
        text.push_str("```\r\n\r\n");
    }
    for encoding in ["utf-8", "utf-16le", "utf-16be"] {
        let mut raw = match encoding {
            "utf-8" => Vec::new(),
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
        let physical = |offset| {
            u64::try_from(if encoding == "utf-8" {
                offset
            } else {
                2 + 2 * text.get(..offset).unwrap().encode_utf16().count()
            })
            .unwrap()
        };
        let provider = Arc::new(provider());
        let fixture = Fixture::new(MARKDOWN, &raw);
        let budget = limits();
        let input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(MARKDOWN),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(false);
        let result = analyze(
            &analyzer(&provider, MARKDOWN),
            &input,
            &ExtensionSupport::default(),
        );
        let document = result.document();
        validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
        let mut identities = BTreeSet::new();
        for body in &bodies {
            let mut launch = None;
            let mut parameter = None;
            for (name, kind, offset) in [
                (
                    "complete task",
                    EntityKind::Function,
                    BODY.find("complete task").unwrap(),
                ),
                (
                    "launch task",
                    EntityKind::Function,
                    BODY.find("launch task").unwrap(),
                ),
                (
                    "ticket",
                    EntityKind::Parameter,
                    BODY.find("ticket:").unwrap(),
                ),
            ] {
                let span = SourceSpan::new(
                    fixture.source.span().file(),
                    physical(body.start + offset),
                    physical(body.start + offset + name.len()),
                )
                .unwrap();
                let definitions: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source.span() == span
                    })
                    .collect();
                assert_eq!(definitions.len(), 1, "{encoding}: {name}");
                let definition = definitions[0];
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("a body-owned written name must have a definition")
                };
                assert!(
                    identities.insert(symbol),
                    "adjacent examples have distinct owners"
                );
                let entity = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.language, "nu");
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                for source in [entity.evidence.source.as_ref().unwrap(), &definition.source] {
                    assert_eq!(source.repository(), fixture.source.repository());
                    assert_eq!(source.generation(), fixture.source.generation());
                    assert_eq!(source.content_hash(), content_hash(&raw));
                    assert_eq!(source.span().file(), fixture.source.span().file());
                }
                match kind {
                    EntityKind::Function if name == "launch task" => launch = Some(symbol),
                    EntityKind::Parameter => parameter = Some(symbol),
                    _ => {}
                }
            }
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(launch.unwrap())
                    && edge.object == RelationEndpoint::Entity(parameter.unwrap())
            }));
        }
        assert_eq!(identities.len(), 6);
        let references: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                matches!(
                    site.syntax_kind.as_str(),
                    "nu.value.reference" | "nu.completer.reference"
                )
            })
            .collect();
        assert_eq!(references.len(), 4);
        for site in references {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert_eq!(site.source.content_hash(), fixture.source.content_hash());
            assert!(document.skipped_regions.iter().any(|gap| {
                gap.detail == "nu-current-source-formal-or-completer-binding-unavailable"
                    && gap.source.span() == site.source.span()
            }));
            assert!(!document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
            }));
        }
        assert!(
            document
                .relations
                .iter()
                .all(|edge| edge.predicate != RelationPredicate::Calls)
        );
        assert_eq!(document.files.len(), 1);
        assert_eq!(document.files[0].content_hash, content_hash(&raw));
    }
}

#[test]
fn markdown_nushell_recovered_fence_cannot_borrow_clean_neighbor_name_authority() {
    let source = concat!(
        "# Examples λ😀\r\n\r\n",
        "def outside [] {}\r\n\r\n",
        "```nu\r\ndef broken [ticket: string] { print $ticket\r\n```\r\n\r\n",
        "```nu\r\ndef healthy [ticket: string] { print $ticket }\r\n```\r\n",
    );
    let provider = Arc::new(provider());
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let input = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let result = analyze(
        &analyzer(&provider, MARKDOWN),
        &input,
        &ExtensionSupport::default(),
    );
    let document = result.document();
    validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
    assert!(
        document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-error-recovery")
    );
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "markdown-code-parse-unavailable")
    );
    let healthy = source.find("def healthy").unwrap();
    let mut written = Vec::new();
    for entity in document.entities.iter().filter(|entity| {
        entity.language == "nu"
            && matches!(entity.kind, EntityKind::Function | EntityKind::Parameter)
    }) {
        assert!(
            entity.evidence.source.as_ref().unwrap().span().start_byte()
                >= u64::try_from(healthy).unwrap()
        );
        assert_eq!(
            entity.evidence.source.as_ref().unwrap().content_hash(),
            fixture.source.content_hash()
        );
        written.push((entity.kind, entity.canonical_name.as_str()));
    }
    written.sort();
    let mut expected = vec![
        (EntityKind::Function, "healthy"),
        (EntityKind::Parameter, "ticket"),
    ];
    expected.sort();
    assert_eq!(written, expected);
    assert!(document.occurrences.iter().all(|site| {
        !site.syntax_kind.as_str().starts_with("nu.")
            || site.role != OccurrenceRole::Read
            || matches!(site.target, OccurrenceTarget::Unresolved { .. })
    }));
    assert!(
        document
            .relations
            .iter()
            .all(|edge| edge.predicate != RelationPredicate::Calls)
    );
}

#[test]
fn markdown_handlebars_fences_own_written_parameters_in_physical_body_frames() {
    const BODY: &str = "{{#each values as |item|}}{{item}}{{/each}}";
    let mut text = String::from("# Examples λ😀\r\n\r\n");
    let mut frames = Vec::new();
    for _ in 0..2 {
        let start = text.len();
        text.push_str("```handlebars\r\n");
        let body_start = text.len();
        text.push_str(BODY);
        text.push_str("\r\n");
        let body_end = text.len();
        text.push_str("```\r\n");
        frames.push((start..text.len(), body_start..body_end));
        text.push_str("\r\n");
    }
    for encoding in ["utf-8", "utf-16le", "utf-16be"] {
        let mut raw = match encoding {
            "utf-8" => Vec::new(),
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
        let physical = |offset| {
            u64::try_from(if encoding == "utf-8" {
                offset
            } else {
                2 + 2 * text.get(..offset).unwrap().encode_utf16().count()
            })
            .unwrap()
        };
        let provider = Arc::new(provider());
        let fixture = Fixture::new(MARKDOWN, &raw);
        let budget = limits();
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(MARKDOWN),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(false);
        let result = analyze(
            &analyzer(&provider, MARKDOWN),
            &request,
            &ExtensionSupport::default(),
        );
        let document = result.document();
        validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(document.files.len(), 1);
        assert_eq!(document.files[0].language, "markdown");
        let modules: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.language == "handlebars" && entity.kind == EntityKind::Module)
            .collect();
        assert_eq!(modules.len(), 2, "{encoding}: {:?}", document.entities);
        let mut identities = BTreeSet::new();
        for (fence, body) in &frames {
            let span = |start, end| {
                SourceSpan::new(fixture.source.span().file(), physical(start), physical(end))
                    .unwrap()
            };
            let module = modules
                .iter()
                .find(|module| {
                    module.evidence.source.as_ref().unwrap().span() == span(body.start, body.end)
                })
                .unwrap();
            assert!(identities.insert(module.id));
            let Some(rootlight_ir::ContainerRef::Entity(code_id)) = module.container else {
                panic!("a fenced Handlebars module must own only its code body");
            };
            assert!(identities.insert(code_id));
            let code = document
                .entities
                .iter()
                .find(|entity| entity.id == code_id)
                .unwrap();
            assert_eq!(code.kind, EntityKind::Module);
            assert_eq!(code.language, "markdown");
            assert_eq!(code.canonical_name, "<code-block>");
            assert_eq!(
                code.evidence.source.as_ref().unwrap().span(),
                span(fence.start, fence.end)
            );
            let parameters: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Parameter
                        && entity.language == "handlebars"
                        && entity.container == Some(rootlight_ir::ContainerRef::Entity(module.id))
                })
                .collect();
            assert_eq!(parameters.len(), 1);
            let parameter = parameters[0];
            assert!(identities.insert(parameter.id));
            assert_eq!(parameter.canonical_name, "item");
            let definition_span = span(body.start + 19, body.start + 23);
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition && site.source.span() == definition_span
                })
                .collect();
            assert_eq!(definitions.len(), 1);
            let definition = definitions[0];
            assert_eq!(definition.syntax_kind, "handlebars.block_name.definition");
            assert_eq!(
                definition.target,
                OccurrenceTarget::Resolved {
                    symbol: parameter.id
                }
            );
            assert_eq!(definition.enclosing, Some(module.id));
            assert_eq!(parameter.evidence.source.as_ref(), Some(&definition.source));
            assert_eq!(definition.syntactic_text_hash, content_hash(b"item"));
            for source in [module.evidence.source.as_ref().unwrap(), &definition.source] {
                assert_eq!(source.repository(), fixture.source.repository());
                assert_eq!(source.generation(), fixture.source.generation());
                assert_eq!(source.content_hash(), content_hash(&raw));
            }
            let use_span = span(body.start + 28, body.start + 32);
            let references: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.syntax_kind == "handlebars.block_value.reference"
                        && site.source.span() == use_span
                })
                .collect();
            assert_eq!(references.len(), 1);
            assert_eq!(references[0].role, OccurrenceRole::Read);
            assert_eq!(references[0].enclosing, Some(module.id));
            assert!(matches!(
                references[0].target,
                OccurrenceTarget::Unresolved { .. }
            ));
            assert!(document.skipped_regions.iter().any(|gap| {
                gap.detail == "handlebars-current-source-block-parameter-binding-unavailable"
                    && gap.source.span() == use_span
            }));
            assert!(!document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(references[0].id)
            }));
        }
        assert_eq!(identities.len(), 6);
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Parameter)
                .count(),
            2
        );
    }
}

#[test]
fn markdown_handlebars_incomplete_and_disjoint_fences_cannot_borrow_a_binding_census() {
    for prefix in [
        concat!(
            "```handlebars\n{{#each values as |item|}}\n```\n\n",
            "```handlebars\n{{item}}{{/each}}\n```\n\n",
        ),
        concat!(
            "> ```handlebars\n",
            "> {{#each values as |item|}}\n",
            "> {{item}}\n",
            "> {{/each}}\n",
            "> ```\n\n",
        ),
    ] {
        let mut text = String::from(prefix);
        text.push_str("```handlebars\n");
        let complete_start = u64::try_from(text.len()).unwrap();
        text.push_str("{{#each values as |item|}}{{item}}{{/each}}\n```\n");
        let result = output(&text);
        let document = result.document();
        let parameters: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Parameter && entity.language == "handlebars"
            })
            .collect();
        assert_eq!(parameters.len(), 1, "{prefix:?}: {:?}", document.entities);
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Parameter)
                .count(),
            1
        );
        assert_eq!(parameters[0].canonical_name, "item");
        assert_eq!(
            parameters[0]
                .evidence
                .source
                .as_ref()
                .unwrap()
                .span()
                .start_byte(),
            complete_start + 19
        );
        let definitions: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.syntax_kind == "handlebars.block_name.definition"
            })
            .collect();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].source.span().start_byte(),
            complete_start + 19
        );
        assert_eq!(
            definitions[0].target,
            OccurrenceTarget::Resolved {
                symbol: parameters[0].id
            }
        );
        assert!(
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.syntax_kind.starts_with("handlebars.")
                        && site.role != OccurrenceRole::Definition
                })
                .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
        );
        assert!(document.skipped_regions.iter().any(|gap| {
            gap.detail == "markdown-code-semantics-unavailable"
                || gap.detail == "markdown-code-parse-unavailable"
        }));
    }
}

const MARKDOWN: LanguageCase = LanguageCase {
    name: "markdown",
    path: "docs/storage.md",
    frontend: "tree-sitter-md-0.5.3",
    source: "# Storage *rules*\r\n\r\nIntro.\r\n\r\n## Shared cache\r\n\r\n[Guide]: <guide.md> \"Help\"\r\n\r\nBody.\r\n\r\nOther section\r\n=============\r\nTail.\r\n",
    generated: false,
    body_before: "Body.",
    body_after: "Longer replacement body.",
};

fn output(source: &str) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let result = analyze(
        &analyzer(&provider, MARKDOWN),
        &request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    result
}

fn cobol_markdown_body(language: &str, ending: &str) -> String {
    let prefix = if language == "cobol-fixed" {
        "       "
    } else {
        ""
    };
    [
        "identification division.",
        "program-id. Example.",
        "data division.",
        "working-storage section.",
        "01 Stored pic 9.",
        "procedure division.",
        "Main.",
        "move Stored to Stored.",
        "goback.",
        "end program Example.",
    ]
    .iter()
    .map(|line| format!("{prefix}{line}{ending}"))
    .collect()
}

#[test]
fn markdown_cobol_physical_fences_preserve_profiles_host_evidence_and_replay() {
    for ending in ["\n", "\r\n"] {
        let mut source = format!("# Examples λ😀{ending}{ending}");
        let mut fences = Vec::new();
        for language in ["cobol-fixed", "cobol-free", "cobol-fixed", "cobol-free"] {
            let fence_start = source.len();
            source.push_str(&format!("~~~{language}{ending}"));
            let body_start = source.len();
            source.push_str(&cobol_markdown_body(language, ending));
            let body_end = source.len();
            source.push_str(&format!("~~~{ending}"));
            fences.push((language, fence_start..source.len(), body_start..body_end));
            source.push_str(ending);
        }
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, MARKDOWN);
        let fixture = Fixture::new(MARKDOWN, source.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
        let demand = provider
            .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
            .unwrap();
        let (result, artifact) = analyzer
            .analyze_and_capture(
                &initial,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            demand
        );
        let document = result.document();
        let mut identities = BTreeSet::new();
        for (language, fence, body) in &fences {
            let local = |span: SourceSpan| {
                span.start_byte() >= u64::try_from(body.start).unwrap()
                    && span.end_byte() <= u64::try_from(body.end).unwrap()
            };
            let entities: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == *language
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| local(source.span()))
                })
                .collect();
            assert_eq!(
                entities.len(),
                3,
                "{language}: {:?}",
                document.skipped_regions
            );
            assert_eq!(
                entities
                    .iter()
                    .map(|entity| entity.canonical_name.as_str())
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from(["Example", "Stored", "Main"])
            );
            for entity in &entities {
                assert!(
                    identities.insert(entity.id),
                    "neighboring fences have separate owners"
                );
            }
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && local(site.source.span()))
                .collect();
            assert_eq!(definitions.len(), 3);
            for site in definitions {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("written definition must retain its own entity");
                };
                let entity = entities.iter().find(|entity| entity.id == symbol).unwrap();
                let span = site.source.span();
                let text = &source[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()];
                assert_eq!(text, entity.canonical_name);
                assert_eq!(site.syntactic_text_hash, content_hash(text.as_bytes()));
                assert_eq!(site.source.content_hash(), fixture.source.content_hash());
                assert_eq!(site.source.generation(), fixture.source.generation());
                assert_eq!(site.source.span().file(), fixture.source.span().file());
                assert_eq!(
                    site.id,
                    rootlight_ir::derive_occurrence_record_id(site).unwrap()
                );
            }
            let program = entities
                .iter()
                .find(|entity| entity.canonical_name == "Example")
                .unwrap();
            let prefix = if *language == "cobol-fixed" {
                "       "
            } else {
                ""
            };
            let header = format!("identification division.{ending}{prefix}program-id. Example.");
            let header_start = body.start + prefix.len();
            let signatures: Vec<_> = document
                .extensions
                .iter()
                .filter_map(|envelope| {
                    if envelope.namespace != rootlight_ir::LEXICAL_EXTENSION_NAMESPACE {
                        return None;
                    }
                    let evidence =
                        rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                    (evidence.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                        && evidence.subject() == rootlight_ir::FactRef::Entity(program.id))
                    .then_some((envelope, evidence))
                })
                .collect();
            assert_eq!(signatures.len(), 1);
            assert_eq!(signatures[0].1.text(), header);
            let header_source = signatures[0].0.evidence.source.as_ref().unwrap();
            assert_eq!(
                header_source.span().start_byte(),
                u64::try_from(header_start).unwrap()
            );
            assert_eq!(
                header_source.span().end_byte(),
                u64::try_from(header_start + header.len()).unwrap()
            );
            assert_eq!(header_source.content_hash(), fixture.source.content_hash());
            assert!(document.skipped_regions.iter().any(|gap| {
                gap.detail == "markdown-code-semantics-unavailable"
                    && gap.domain == FactDomain::Relations
                    && gap.source.span().start_byte() == u64::try_from(fence.start).unwrap()
                    && gap.source.span().end_byte() == u64::try_from(fence.end).unwrap()
            }));
            assert!(!document.skipped_regions.iter().any(|gap| {
                gap.detail == "signature-capture-unavailable" && local(gap.source.span())
            }));
        }
        assert_eq!(identities.len(), 12);
        assert!(
            document
                .occurrences
                .iter()
                .filter(|site| site.syntax_kind.starts_with("cobol.")
                    && site.role != OccurrenceRole::Definition)
                .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
        );
        assert!(document.relations.iter().all(|edge| matches!(
            edge.predicate,
            RelationPredicate::Contains
                | RelationPredicate::Declares
                | RelationPredicate::DefinesAt
        )));
        let changed = fixture.next_generation();
        let next = request(&changed.snapshot, &changed.source, MARKDOWN, &budget);
        let replay = analyzer
            .analyze_from_artifact(
                &next,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let (fresh, _) = analyzer
            .analyze_and_capture(
                &next,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(replay.document(), fresh.document());
        assert_eq!(replay.report(), fresh.report());
    }
}

#[test]
fn markdown_cobol_container_and_deindented_fences_remain_scoped_opaque_source() {
    for language in ["cobol-fixed", "cobol-free"] {
        for ending in ["\n", "\r\n"] {
            let body = cobol_markdown_body(language, ending);
            for (opening, prefix, closing) in [
                ("> ~~~", "> ", "> ~~~"),
                ("- ~~~", "  ", "  ~~~"),
                ("   ~~~", "   ", "   ~~~"),
            ] {
                let mut source = format!("# Examples{ending}{ending}{opening}{language}{ending}");
                for line in body.split_terminator(ending) {
                    source.push_str(&format!("{prefix}{line}{ending}"));
                }
                source.push_str(&format!("{closing}{ending}{ending}"));
                let healthy_start = source.len();
                source.push_str(&format!("~~~{language}{ending}{body}~~~{ending}"));
                let provider = provider();
                let fixture = Fixture::new(MARKDOWN, source.as_bytes());
                let budget = limits();
                let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
                let parsed = rootlight_adapter_sdk::execute_parse(
                    &provider,
                    &initial.to_parse_request(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
                let opaque: Vec<_> = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.syntax_kind().as_str() == "markdown.code_block.signature"
                            && fact.span().end_byte() <= u64::try_from(healthy_start).unwrap()
                    })
                    .collect();
                assert_eq!(opaque.len(), 1, "{language}: {opening}");
                assert!(!parsed.facts().iter().any(|fact| {
                    fact.syntax_kind().as_str().starts_with("cobol.")
                        && fact.span().start_byte() < u64::try_from(healthy_start).unwrap()
                }));
                let result = output(&source);
                let document = result.document();
                let gaps: Vec<_> = document
                    .skipped_regions
                    .iter()
                    .filter(|gap| {
                        gap.detail == "markdown-embedded-analysis-unavailable"
                            && gap.source.span() == opaque[0].span()
                    })
                    .collect();
                assert_eq!(gaps.len(), 1);
                assert_eq!(gaps[0].domain, FactDomain::Entities);
                assert_eq!(gaps[0].reason, SkippedRegionReason::UnsupportedConstruct);
                assert_eq!(
                    gaps[0].source.content_hash(),
                    content_hash(source.as_bytes())
                );
                let entities: Vec<_> = document
                    .entities
                    .iter()
                    .filter(|entity| entity.language == language)
                    .collect();
                assert_eq!(entities.len(), 3);
                assert!(entities.iter().all(|entity| {
                    entity.evidence.source.as_ref().unwrap().span().start_byte()
                        >= u64::try_from(healthy_start).unwrap()
                }));
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| site.role == OccurrenceRole::Definition
                            && site.syntax_kind.starts_with("cobol."))
                        .count(),
                    3
                );
            }
        }
    }
}

#[test]
fn markdown_cobol_eof_and_error_markers_keep_exact_profile_and_neighbor_sources() {
    for language in ["cobol-fixed", "cobol-free"] {
        for ending in ["\n", "\r\n"] {
            let body = cobol_markdown_body(language, ending);
            for trailing_newline in [false, true] {
                let body = if trailing_newline {
                    body.as_str()
                } else {
                    body.strip_suffix(ending).unwrap()
                };
                let source = format!("~~~{language}{ending}{body}");
                let provider = provider();
                let fixture = Fixture::new(MARKDOWN, source.as_bytes());
                let budget = limits();
                let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
                let parsed = rootlight_adapter_sdk::execute_parse(
                    &provider,
                    &initial.to_parse_request(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
                let mut host_parser = tree_sitter::Parser::new();
                host_parser
                    .set_language(&tree_sitter_md::LANGUAGE.into())
                    .unwrap();
                let host = host_parser.parse(&source, None).unwrap();
                let result = output(&source);
                assert_eq!(
                    result
                        .document()
                        .entities
                        .iter()
                        .filter(|entity| entity.language == language)
                        .count(),
                    3,
                    "{language}, ending={ending:?}, trailing_newline={trailing_newline}, host={}",
                    host.root_node().kind()
                );
                let marker = if language == "cobol-fixed" {
                    "markdown.cobol_fixed_code_parsed.signature"
                } else {
                    "markdown.cobol_free_code_parsed.signature"
                };
                let markers: Vec<_> = parsed
                    .facts()
                    .iter()
                    .filter(|fact| fact.syntax_kind().as_str() == marker)
                    .collect();
                assert_eq!(markers.len(), 1);
                assert_eq!(markers[0].span(), fixture.source.span());
                let definitions: Vec<_> = result
                    .document()
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.syntax_kind.starts_with("cobol.")
                    })
                    .collect();
                assert_eq!(definitions.len(), 3);
                assert_eq!(
                    definitions
                        .iter()
                        .map(|site| {
                            assert_eq!(site.source.content_hash(), fixture.source.content_hash());
                            assert_eq!(site.source.generation(), fixture.source.generation());
                            assert!(matches!(site.target, OccurrenceTarget::Resolved { .. }));
                            let span = site.source.span();
                            &source[usize::try_from(span.start_byte()).unwrap()
                                ..usize::try_from(span.end_byte()).unwrap()]
                        })
                        .collect::<BTreeSet<_>>(),
                    BTreeSet::from(["Example", "Stored", "Main"])
                );
                if host.root_node().is_error() {
                    assert_eq!(parsed.report().coverage().status(), CoverageStatus::Unknown);
                    assert_eq!(result.report().coverage().status(), CoverageStatus::Unknown);
                    assert!(result.document().skipped_regions.iter().any(|gap| {
                        gap.detail == "syntax-error-recovery"
                            && gap.domain == FactDomain::Diagnostics
                            && gap.reason == SkippedRegionReason::ParseError
                            && gap.source == fixture.source
                    }));
                }
                assert!(
                    !result
                        .document()
                        .skipped_regions
                        .iter()
                        .any(|gap| gap.detail == "markdown-embedded-analysis-unavailable"
                            || gap.detail == "markdown-code-parse-unavailable")
                );
            }
            let broken = body.replace("goback.", "@@@.");
            let source = format!(
                "~~~{language}{ending}{broken}~~~{ending}{ending}~~~{language}{ending}{body}~~~{ending}"
            );
            let healthy_start = source
                .find(&format!("~~~{language}{ending}{body}"))
                .unwrap();
            let provider = provider();
            let fixture = Fixture::new(MARKDOWN, source.as_bytes());
            let budget = limits();
            let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
            let parsed = rootlight_adapter_sdk::execute_parse(
                &provider,
                &initial.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let marker = if language == "cobol-fixed" {
                "markdown.cobol_fixed_code_error.signature"
            } else {
                "markdown.cobol_free_code_error.signature"
            };
            let errors: Vec<_> = parsed
                .facts()
                .iter()
                .filter(|fact| fact.syntax_kind().as_str() == marker)
                .collect();
            assert_eq!(errors.len(), 1);
            let result = output(&source);
            let document = result.document();
            let gap = document
                .skipped_regions
                .iter()
                .find(|gap| gap.detail == "markdown-code-parse-unavailable")
                .unwrap();
            assert_eq!(gap.source.span(), errors[0].span());
            assert_eq!(gap.reason, SkippedRegionReason::ParseError);
            assert_eq!(gap.source.content_hash(), content_hash(source.as_bytes()));
            let programs: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == language
                        && entity.kind == EntityKind::Module
                        && entity.canonical_name == "Example"
                })
                .collect();
            assert_eq!(
                programs.len(),
                2,
                "healthy native headers survive a body error"
            );
            assert!(programs.iter().any(|entity| {
                entity.evidence.source.as_ref().unwrap().span().start_byte()
                    < u64::try_from(healthy_start).unwrap()
            }));
            assert!(programs.iter().any(|entity| {
                entity.evidence.source.as_ref().unwrap().span().start_byte()
                    >= u64::try_from(healthy_start).unwrap()
            }));
            assert!(
                !document
                    .entities
                    .iter()
                    .any(|entity| entity.language == "markdown"
                        && matches!(
                            entity.canonical_name.as_str(),
                            "Example" | "Stored" | "Main"
                        ))
            );
        }
    }
}

#[test]
fn markdown_matlab_bindings_keep_host_spans_and_separate_examples() {
    let source = "# Variables λ😀\r\n```matlab\r\nvalue = 1;\r\nvalue = value + 1;\r\n```\r\n```matlab\r\nvalue = 2;\r\nvalue = value + 2;\r\n```\r\n```matlab\r\nresult = value;\r\n```\r\n";
    let result = output(source);
    let variables: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.language == "matlab" && entity.canonical_name == "value")
        .collect();
    assert_eq!(variables.len(), 2);
    assert_ne!(variables[0].id, variables[1].id);
    for variable in variables {
        let sites: Vec<_> = result
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.target
                    == OccurrenceTarget::Resolved {
                        symbol: variable.id,
                    }
            })
            .collect();
        assert_eq!(sites.len(), 3);
        for role in [
            OccurrenceRole::Definition,
            OccurrenceRole::Write,
            OccurrenceRole::Reference,
        ] {
            assert_eq!(sites.iter().filter(|site| site.role == role).count(), 1);
        }
        let definition = sites
            .iter()
            .find(|site| site.role == OccurrenceRole::Definition)
            .unwrap()
            .source
            .span()
            .start_byte();
        for site in sites {
            let span = site.source.span();
            assert_eq!(
                source.get(
                    usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()
                ),
                Some("value")
            );
            assert!(span.start_byte() >= definition);
            assert!(span.start_byte() - definition < 32);
        }
    }
    let offset = source.find("result = value").unwrap() + "result = ".len();
    let read = result
        .document()
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == u64::try_from(offset).unwrap()
        })
        .unwrap();
    assert!(matches!(read.target, OccurrenceTarget::Unresolved { .. }));
}

#[test]
fn markdown_perl_bindings_keep_host_sources_and_separate_lexical_pads() {
    let source = "# Pads λ😀\r\n```perl\r\nmy $value = 1; print $value;\r\n```\r\n```perl\r\nprint $value;\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let target = document
        .entities
        .iter()
        .find(|entity| entity.language == "perl" && entity.canonical_name == "$value")
        .unwrap();
    let mut reads: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "perl.variable_name.reference")
        .collect();
    reads.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(reads.len(), 2);
    assert_eq!(
        reads[0].target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
    assert!(matches!(
        reads[1].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    for read in reads {
        let span = read.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some("$value")
        );
        assert_eq!(read.syntactic_text_hash, content_hash(b"$value"));
    }
}

#[test]
fn markdown_perl_package_storage_does_not_escape_its_example() {
    let source = "# Packages λ😀\r\n```perl\r\npackage Harbor; our $value = 1; print $Harbor::value;\r\n```\r\n```perl\r\npackage Harbor; print $Harbor::value;\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let namespaces: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| entity.language == "perl" && entity.canonical_name == "Harbor")
        .collect();
    assert_eq!(namespaces.len(), 2);
    assert_ne!(namespaces[0].id, namespaces[1].id);
    let variable = document
        .entities
        .iter()
        .find(|entity| entity.canonical_name == "$value")
        .unwrap();
    let mut reads: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "perl.variable_name.reference")
        .collect();
    reads.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(reads.len(), 2);
    assert_eq!(
        reads[0].target,
        OccurrenceTarget::Resolved {
            symbol: variable.id
        }
    );
    assert!(matches!(
        reads[1].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    for read in reads {
        let span = read.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some("$Harbor::value")
        );
        assert_eq!(read.syntactic_text_hash, content_hash(b"$Harbor::value"));
    }
}

#[test]
fn markdown_perl_glob_mutations_stay_inside_their_example() {
    let source = "# Storage λ😀\r\n```perl\r\npackage Harbor; sub value { 13 } *value = sub { 29 }; value();\r\n```\r\n```perl\r\npackage Harbor; sub value { 17 } value();\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.syntax_kind == "perl.static_function_name.reference"
        })
        .collect();
    calls.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(calls.len(), 2);
    assert!(matches!(
        calls[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    let OccurrenceTarget::Resolved { symbol } = calls[1].target else {
        panic!("the independent example must retain its callable target")
    };
    let target = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert!(
        target.evidence.source.as_ref().unwrap().span().start_byte()
            > calls[0].source.span().end_byte()
    );
    for call in calls {
        let span = call.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some("value")
        );
    }
}

#[test]
fn markdown_perl_bare_calls_do_not_borrow_later_or_neighbor_declarations() {
    let source = "# Functions λ😀\r\n```perl\r\npackage Harbor; sub value { 13 } my $result = value;\r\n```\r\n```perl\r\npackage Harbor; my $before = value; sub value { 29 } my $after = value;\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let mut definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntactic_text_hash == content_hash(b"value")
        })
        .collect();
    definitions.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(definitions.len(), 2);
    assert_ne!(definitions[0].target, definitions[1].target);
    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "perl.bare_function_name.reference")
        .collect();
    calls.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(calls.len(), 3);
    for (site, target) in calls.into_iter().zip([Some(0), None, Some(1)]) {
        let span = site.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some("value")
        );
        assert_eq!(site.syntactic_text_hash, content_hash(b"value"));
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == RelationPredicate::Calls
            })
            .collect();
        if let Some(target) = target {
            assert_eq!(site.target, definitions[target].target);
            assert_eq!(site.role, OccurrenceRole::CallSite);
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&site.source));
        } else {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(edges.is_empty());
        }
    }
}

#[test]
fn markdown_perl_qualified_storage_and_root_aliases_stay_inside_their_example() {
    let source = "# Functions λ😀\r\n```perl\r\nsub main::Cove::value { 13 } ::Cove::value();\r\n```\r\n```perl\r\nsub Cove::value { 29 } main::Cove::value();\r\n```\r\n```perl\r\nCove::value();\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let functions: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function)
        .collect();
    assert_eq!(functions.len(), 2);
    assert_ne!(functions[0].id, functions[1].id);
    assert!(
        functions.iter().all(
            |entity| entity.canonical_name == "value" && entity.qualified_name == "Cove::value"
        )
    );
    let mut definitions: Vec<_> = document.occurrences.iter().filter(|site| {
        site.role == OccurrenceRole::Definition && matches!(site.target,
            OccurrenceTarget::Resolved { symbol } if functions.iter().any(|entity| entity.id == symbol))
    }).collect();
    definitions.sort_by_key(|site| site.source.span().start_byte());
    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "perl.static_function_name.reference")
        .collect();
    calls.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(definitions.len(), 2);
    assert_eq!(calls.len(), 3);
    for (site, (name, target)) in calls.iter().zip([
        ("::Cove::value", Some(0)),
        ("main::Cove::value", Some(1)),
        ("Cove::value", None),
    ]) {
        assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
        let span = site.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some(name)
        );
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == RelationPredicate::Calls
            })
            .collect();
        if let Some(target) = target {
            assert_eq!(site.target, definitions[target].target);
            assert_eq!(site.role, OccurrenceRole::CallSite);
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&site.source));
        } else {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(edges.is_empty());
        }
    }
}

#[test]
fn markdown_perl_evaluated_replacements_keep_separate_call_targets() {
    let source = "# Calls λ😀\r\n```perl\r\nsub adjust { 13 } my $text = 'x'; $text =~ s/x/adjust()/e;\r\n```\r\n```perl\r\nsub adjust { 29 } my $text = 'y'; $text =~ s/y/adjust()/e;\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let mut definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntactic_text_hash == content_hash(b"adjust")
        })
        .collect();
    definitions.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(definitions.len(), 2);
    assert_ne!(definitions[0].target, definitions[1].target);
    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.syntactic_text_hash == content_hash(b"adjust")
        })
        .collect();
    calls.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(calls.len(), 2);
    for (call, definition) in calls.into_iter().zip(definitions) {
        assert_eq!(call.target, definition.target);
        let span = call.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some("adjust")
        );
    }
}

#[test]
fn markdown_perl_direct_coderef_calls_keep_embedded_identity_and_sources() {
    let source = "# Calls λ😀\r\n```perl\r\nsub value { 13 } (\\&value)->();\r\n```\r\n```perl\r\nsub value { 29 } ((\\&value))->();\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let mut definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntactic_text_hash == content_hash(b"value")
        })
        .collect();
    definitions.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(definitions.len(), 2);
    assert_ne!(definitions[0].target, definitions[1].target);
    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite)
        .collect();
    calls.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(calls.len(), 2);
    for (call, definition) in calls.into_iter().zip(definitions) {
        assert_eq!(call.target, definition.target);
        let span = call.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some("&value")
        );
        assert_eq!(call.syntactic_text_hash, content_hash(b"&value"));
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&call.source)
        }));
    }
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.syntax_kind == "perl.coderef_application.reference")
    );
}

#[test]
fn markdown_perl_variable_coderef_values_and_effects_stay_inside_their_example() {
    let source = "# Calls λ😀\r\n```perl\r\nsub value { 13 } my $call = \\&value; my $copy = $call; $copy->();\r\n```\r\n```perl\r\nsub value { 29 } my $call = \\&value; eval '1'; $call->();\r\n```\r\n```perl\r\n$call->();\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let definition = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntactic_text_hash == content_hash(b"value")
        })
        .unwrap();
    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "perl.coderef_application.reference")
        .collect();
    calls.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(calls.len(), 3);
    for (index, call) in calls.into_iter().enumerate() {
        let written = if index == 0 { "$copy->()" } else { "$call->()" };
        let span = call.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some(written)
        );
        assert_eq!(call.syntactic_text_hash, content_hash(written.as_bytes()));
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(call.id)
                    && edge.predicate == RelationPredicate::Calls
            })
            .collect();
        if index == 0 {
            assert_eq!(call.target, definition.target);
            assert_eq!(call.role, OccurrenceRole::CallSite);
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&call.source));
        } else {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            assert!(edges.is_empty());
        }
    }
}

#[test]
fn markdown_perl_grouped_coderef_receivers_keep_host_offsets_and_separate_pads() {
    let source = "# Calls λ😀\r\n```perl\r\nsub value { 13 } my $call = \\&value; ($call)->();\r\n```\r\n```perl\r\nsub value { 29 } my $call = \\&value; (($call))->();\r\n```\r\n```perl\r\n($call)->();\r\n```\r\n";
    let result = output(source);
    let document = result.document();
    let mut definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntactic_text_hash == content_hash(b"value")
        })
        .collect();
    definitions.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(definitions.len(), 2);
    assert_ne!(definitions[0].target, definitions[1].target);
    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "perl.coderef_application.reference")
        .collect();
    calls.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(calls.len(), 3);
    for (index, (call, written)) in calls
        .iter()
        .zip(["($call)->()", "(($call))->()", "($call)->()"])
        .enumerate()
    {
        let span = call.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some(written)
        );
        assert_eq!(call.syntactic_text_hash, content_hash(written.as_bytes()));
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(call.id)
                    && edge.predicate == RelationPredicate::Calls
            })
            .collect();
        if index < 2 {
            assert_eq!(call.target, definitions[index].target);
            assert_eq!(call.role, OccurrenceRole::CallSite);
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&call.source));
        } else {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            assert!(edges.is_empty());
        }
    }
}

#[test]
fn markdown_perl_function_imports_and_storage_stay_inside_their_example() {
    let source = "# Functions λ😀\r\n```perl\r\npackage Harbor; use subs qw(reverse); sub reverse { 29 } reverse('abc');\r\n```\r\n```perl\r\npackage Harbor; sub reverse { 41 } reverse('abc'); &reverse();\r\n```\r\n";
    assert_perl_function_example_isolation(source);
}

#[test]
fn markdown_perl_grouped_imports_stay_inside_their_example() {
    let source = "# Functions λ😀\r\n```perl\r\npackage Harbor; use subs ((('reverse'))); sub reverse { 29 } reverse('abc');\r\n```\r\n```perl\r\npackage Harbor; sub reverse { 41 } reverse('abc'); &reverse();\r\n```\r\n";
    assert_perl_function_example_isolation(source);
}

fn assert_perl_function_example_isolation(source: &str) {
    let result = output(source);
    let document = result.document();
    let mut definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntactic_text_hash == content_hash(b"reverse")
        })
        .collect();
    definitions.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(definitions.len(), 2);
    assert_ne!(definitions[0].target, definitions[1].target);
    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            matches!(
                site.syntax_kind.as_str(),
                "perl.importable_function_name.reference" | "perl.amper_function_name.reference"
            )
        })
        .collect();
    calls.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].target, definitions[0].target);
    assert!(matches!(
        calls[1].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert_eq!(calls[2].target, definitions[1].target);
    for (call, written) in calls.into_iter().zip(["reverse", "reverse", "&reverse"]) {
        let span = call.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some(written)
        );
        assert_eq!(call.syntactic_text_hash, content_hash(written.as_bytes()));
        if let OccurrenceTarget::Resolved { symbol } = call.target {
            assert_eq!(call.role, OccurrenceRole::CallSite);
            let edges: Vec<_> = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(call.id)
                        && edge.predicate == RelationPredicate::Calls
                })
                .collect();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].object, RelationEndpoint::Entity(symbol));
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&call.source));
        }
    }
}

#[test]
fn markdown_matlab_local_calls_do_not_escape_their_example() {
    let source = "# Calls λ😀\r\n```matlab\r\nfunction result = entry(value)\r\nresult = helper(value);\r\nend\r\nfunction result = helper(value)\r\nresult = value;\r\nend\r\n```\r\n```matlab\r\nresult = helper(1);\r\n```\r\n";
    let result = output(source);
    let calls: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite)
        .collect();
    assert_eq!(calls.len(), 1);
    let span = calls[0].source.span();
    assert_eq!(
        source.get(
            usize::try_from(span.start_byte()).unwrap()..usize::try_from(span.end_byte()).unwrap()
        ),
        Some("helper(value)")
    );
    let offset = u64::try_from(source.find("helper(1)").unwrap()).unwrap();
    let unresolved: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|site| site.source.span().start_byte() == offset)
        .collect();
    assert_eq!(unresolved.len(), 2);
    assert!(
        unresolved
            .iter()
            .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
    );
}

#[test]
fn markdown_nix_merged_sets_preserve_recursion_and_host_definition_sites() {
    let source = "# Sets λ😀\r\n```nix\r\nlet a = rec { field = 1; }; a.added = field; in a\r\n```\r\n```nix\r\nlet a = rec { field = 2; }; a.added = field; in a\r\n```\r\n";
    let result = output(source);
    let fields: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.language == "nix" && entity.canonical_name == "field")
        .collect();
    assert_eq!(fields.len(), 2);
    assert_ne!(fields[0].id, fields[1].id);
    for field in fields {
        let span = field.evidence.source.as_ref().unwrap().span();
        let reads: Vec<_> = result
            .document()
            .occurrences
            .iter()
            .filter(|item| {
                item.role == OccurrenceRole::Reference
                    && item.target == (OccurrenceTarget::Resolved { symbol: field.id })
            })
            .collect();
        assert_eq!(reads.len(), 1);
        let read = reads[0].source.span();
        assert_eq!(
            source.get(
                usize::try_from(read.start_byte()).unwrap()
                    ..usize::try_from(read.end_byte()).unwrap()
            ),
            Some("field")
        );
        assert!(read.start_byte() > span.end_byte());
        assert!(read.start_byte() - span.end_byte() < 24);
    }
}

#[test]
fn markdown_nix_literal_keys_preserve_host_spelling_and_example_scope() {
    let source = "# Keys λ😀\r\n```nix\r\nlet ${\"name\"} = 1; in name\r\n```\r\n```nix\r\nlet ${\"name\"} = 2; in name\r\n```\r\n";
    let result = output(source);
    let names: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|item| item.language == "nix" && item.canonical_name == r#"${"name"}"#)
        .collect();
    assert_eq!(names.len(), 2);
    assert_ne!(names[0].id, names[1].id);
    for name in names {
        let definition = result
            .document()
            .occurrences
            .iter()
            .find(|item| {
                item.role == OccurrenceRole::Definition
                    && item.target == (OccurrenceTarget::Resolved { symbol: name.id })
            })
            .unwrap();
        let span = definition.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some(r#"${"name"}"#)
        );
        let reads: Vec<_> = result
            .document()
            .occurrences
            .iter()
            .filter(|item| {
                item.role == OccurrenceRole::Reference
                    && item.target == (OccurrenceTarget::Resolved { symbol: name.id })
            })
            .collect();
        assert_eq!(reads.len(), 1);
        let read = reads[0].source.span();
        assert_eq!(
            source.get(
                usize::try_from(read.start_byte()).unwrap()
                    ..usize::try_from(read.end_byte()).unwrap()
            ),
            Some("name")
        );
        assert!(read.start_byte() > span.end_byte());
        assert!(read.start_byte() - span.end_byte() < 16);
    }
}

#[test]
fn markdown_nix_inherit_from_fields_keep_source_and_local_example_identities() {
    let source = "# Settings λ😀\r\n```nix\r\nlet inherit ({ port = 1; }) port; in port\r\n```\r\n```nix\r\nlet inherit ({ port = 2; }) port; in port\r\n```\r\n";
    let result = output(source);
    let fields: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|item| item.language == "nix" && item.canonical_name == "port")
        .collect();
    assert_eq!(fields.len(), 4);
    for field in fields {
        let definition = field.evidence.source.as_ref().unwrap().span();
        let reads: Vec<_> = result
            .document()
            .occurrences
            .iter()
            .filter(|item| {
                item.role == OccurrenceRole::Reference
                    && item.target == (OccurrenceTarget::Resolved { symbol: field.id })
            })
            .collect();
        assert_eq!(reads.len(), 1);
        let read = reads[0].source.span();
        assert_eq!(
            source.get(
                usize::try_from(read.start_byte()).unwrap()
                    ..usize::try_from(read.end_byte()).unwrap()
            ),
            Some("port")
        );
        assert!(read.start_byte() > definition.end_byte());
        assert!(read.start_byte() - definition.end_byte() < 24);
    }
}

#[test]
fn markdown_nix_selected_attributes_keep_each_example_and_host_source() {
    let source = "# Settings λ😀\r\n```nix\r\nlet settings = { port = 1; }; in settings.port\r\n```\r\n```nix\r\nlet settings = { port = 2; }; in settings.port\r\n```\r\n";
    let result = output(source);
    let fields: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|item| item.language == "nix" && item.canonical_name == "port")
        .collect();
    assert_eq!(fields.len(), 2);
    assert_ne!(fields[0].id, fields[1].id);
    for field in fields {
        let definition = field.evidence.source.as_ref().unwrap().span();
        let reads: Vec<_> = result
            .document()
            .occurrences
            .iter()
            .filter(|item| {
                item.role == OccurrenceRole::Reference
                    && item.target == (OccurrenceTarget::Resolved { symbol: field.id })
            })
            .collect();
        assert_eq!(reads.len(), 1);
        let read = reads[0].source.span();
        assert_eq!(
            source.get(
                usize::try_from(read.start_byte()).unwrap()
                    ..usize::try_from(read.end_byte()).unwrap()
            ),
            Some("port")
        );
        assert!(read.start_byte() > definition.end_byte());
        assert!(read.start_byte() - definition.end_byte() < 32);
    }
}

#[test]
fn markdown_nix_implicit_path_roots_keep_host_sources_and_separate_examples() {
    let source = "# Roots λ😀\r\n```nix\r\nlet a.b = 1; a.c = 2; in a\r\n```\r\n```nix\r\nlet a.d = 3; in a\r\n```\r\n";
    let result = output(source);
    let roots: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.language == "nix" && entity.canonical_name == "a")
        .collect();
    assert_eq!(roots.len(), 2);
    assert_ne!(roots[0].id, roots[1].id);
    for root in roots {
        let evidence = root.evidence.source.as_ref().unwrap();
        assert_eq!(
            source.get(
                usize::try_from(evidence.span().start_byte()).unwrap()
                    ..usize::try_from(evidence.span().end_byte()).unwrap()
            ),
            Some("a")
        );
        assert!(
            result
                .document()
                .occurrences
                .iter()
                .any(|occurrence| occurrence.role == OccurrenceRole::Reference
                    && occurrence.target == (OccurrenceTarget::Resolved { symbol: root.id }))
        );
    }
}

#[test]
fn markdown_nix_bindings_retain_host_coordinates_and_separate_example_owners() {
    let source = "# Examples λ😀\r\n\r\n```nix\r\nlet identity = value: value; in identity 1\r\n```\r\n\r\n```nix\r\nlet identity = value: value; in identity 2\r\n```\r\n";
    let result = output(source);
    for (name, kind) in [
        ("identity", EntityKind::Function),
        ("value", EntityKind::Parameter),
    ] {
        let entities: Vec<_> = result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.canonical_name == name && entity.kind == kind)
            .collect();
        assert_eq!(entities.len(), 2, "{:?}", result.document().entities);
        assert_ne!(entities[0].id, entities[1].id);
        for entity in entities {
            assert_eq!(entity.language, "nix");
            let definition = result
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.role == OccurrenceRole::Definition
                        && occurrence.target == (OccurrenceTarget::Resolved { symbol: entity.id })
                })
                .unwrap();
            let span = definition.source.span();
            assert_eq!(
                source.get(
                    usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()
                ),
                Some(name)
            );
        }
    }
}

#[test]
fn markdown_nix_lexical_bindings_do_not_cross_example_boundaries() {
    let source = "# Examples λ😀\r\n\r\n```nix\r\nlet value = 1; in value\r\n```\r\n\r\n```nix\r\nvalue\r\n```\r\n";
    assert_markdown_nix_lexical_boundaries(source, "value");
}

#[test]
fn markdown_nix_quoted_lexical_bindings_do_not_cross_example_boundaries() {
    let source = "# Examples λ😀\r\n\r\n```nix\r\nlet \"\\value\" = 1; in value\r\n```\r\n\r\n```nix\r\nvalue\r\n```\r\n";
    assert_markdown_nix_lexical_boundaries(source, r#""\value""#);
}

fn assert_markdown_nix_lexical_boundaries(source: &str, definition: &str) {
    let result = output(source);
    let document = result.document();
    let target = document
        .entities
        .iter()
        .find(|entity| entity.canonical_name == definition)
        .unwrap();
    let mut reads: Vec<_> = document
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.syntax_kind == "nix.identifier.reference")
        .collect();
    reads.sort_by_key(|occurrence| occurrence.source.span().start_byte());
    assert_eq!(reads.len(), 2);
    assert_eq!(
        reads[0].target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
    assert!(matches!(
        reads[1].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    for read in reads {
        let span = read.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some("value")
        );
    }
}

#[test]
fn markdown_objective_c_generic_bindings_retain_host_sources_and_distinct_owners() {
    let fixture = include_str!("../../../../tests/fixtures/objective-c/generics.m");
    let source = format!(
        "# Generic types\n\n```objective-c\n{fixture}\n```\n\n```objective-c\n{fixture}\n```\n"
    );
    let result = output(&source);
    let parameters: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::TypeParameter)
        .collect();
    assert_eq!(parameters.len(), 14);
    assert_eq!(
        result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "extra")
            .count(),
        2
    );
    assert_eq!(
        parameters
            .iter()
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
            .len(),
        14
    );
    for parameter in parameters {
        assert_eq!(parameter.language, "objective-c");
        let reference = parameter.evidence.source.as_ref().unwrap();
        let span = reference.span();
        let written = source
            .get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap(),
            )
            .unwrap();
        assert_eq!(written, parameter.canonical_name);
        let occurrence = result
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.role == OccurrenceRole::Definition
                    && occurrence.target
                        == OccurrenceTarget::Resolved {
                            symbol: parameter.id,
                        }
            })
            .unwrap();
        assert_eq!(&occurrence.source, reference);
        assert_eq!(
            occurrence.syntactic_text_hash,
            content_hash(written.as_bytes())
        );
    }
}

#[test]
fn markdown_swift_extension_examples_keep_distinct_stable_method_identities() {
    let fixture = "struct Entry {}\nextension Entry { func copy() -> Entry { return self } }\n";
    let source = format!("# Extensions\n\n```swift\n{fixture}\n```\n\n```swift\n{fixture}\n```\n");
    let initial = output(&source);
    let methods: Vec<_> = initial
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.language == "swift"
                && entity.kind == EntityKind::Method
                && entity.canonical_name == "copy"
        })
        .collect();
    assert_eq!(methods.len(), 2);
    let ids: BTreeSet<_> = methods.iter().map(|entity| entity.id).collect();
    assert_eq!(ids.len(), 2);
    for method in methods {
        let reference = method.evidence.source.as_ref().unwrap();
        let span = reference.span();
        assert_eq!(
            source
                .get(
                    usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()
                )
                .unwrap(),
            "func copy() -> Entry { return self }"
        );
    }
    let changed = output(&source.replace("return self", "return  self"));
    assert_eq!(
        ids,
        changed
            .document()
            .entities
            .iter()
            .filter(|entity| entity.language == "swift"
                && entity.kind == EntityKind::Method
                && entity.canonical_name == "copy")
            .map(|entity| entity.id)
            .collect()
    );
}

#[test]
fn markdown_objective_c_forward_declarations_keep_host_sources_and_separate_examples() {
    let fixture = include_str!("../../../../tests/fixtures/objective-c/forwards.m");
    let source = format!(
        "# Forward types\n\n```objective-c\n{fixture}\n```\n\n```objective-c\n{fixture}\n```\n"
    );
    let result = output(&source);
    let declarations: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.role == OccurrenceRole::Declaration)
        .collect();
    assert_eq!(declarations.len(), 14);
    let mut identities = BTreeSet::new();
    for declaration in declarations {
        let OccurrenceTarget::Resolved { symbol } = declaration.target else {
            panic!("embedded forward declaration has its written identity");
        };
        identities.insert(symbol);
        let entity = result
            .document()
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(entity.language, "objective-c");
        let span = declaration.source.span();
        let written = source
            .get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap(),
            )
            .unwrap();
        assert_eq!(written, entity.canonical_name);
        assert_eq!(
            declaration.syntactic_text_hash,
            content_hash(written.as_bytes())
        );
    }
    assert_eq!(identities.len(), 14);
}

#[test]
fn markdown_lua_bindings_keep_visibility_and_example_boundaries() {
    let source = "# Examples\r\n\r\n~~~lua\r\nlocal outer = 1\r\ndo\r\n  local outer = outer\r\n  local function capture(parameter)\r\n    local snapshot = outer\r\n    local recursive = capture\r\n    return parameter\r\n  end\r\nend\r\nreturn outer\r\n~~~\r\n\r\n~~~lua\r\nlocal first = outer\r\nlocal outer = 2\r\nlocal second = outer\r\nlocal assigned = function() return assigned end\r\n~~~\r\n\r\n~~~rust\r\nfn foreign() {}\r\n~~~\r\n\r\n~~~lua\r\nlocal third = outer\r\nlocal missing = foreign\r\n~~~\r\n";
    let result = assert_lua_reference_bindings_in(
        MARKDOWN,
        source,
        &[
            ("local outer = outer", "outer", Some("local outer = 1")),
            (
                "local snapshot = outer",
                "outer",
                Some("local outer = outer"),
            ),
            (
                "local recursive = capture",
                "capture",
                Some("local function capture"),
            ),
            ("return parameter", "parameter", Some("parameter)")),
            ("return outer", "outer", Some("local outer = 1")),
            ("local first = outer", "outer", None),
            ("local second = outer", "outer", Some("local outer = 2")),
            ("return assigned", "assigned", None),
            ("local third = outer", "outer", None),
            ("local missing = foreign", "foreign", None),
        ],
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "markdown-code-semantics-unavailable")
    );
    assert_eq!(result.report().coverage().status(), CoverageStatus::Bounded);
}

#[test]
fn markdown_lua_bounded_plans_keep_references_without_guessing_targets() {
    let source = format!(
        "> paragraph\n{}\n~~~lua\nlocal value = 1\nreturn value\n~~~\n",
        "> continued\n".repeat(33)
    );
    let result =
        assert_lua_reference_bindings_in(MARKDOWN, &source, &[("return value", "value", None)]);
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "markdown-inline-budget-unavailable")
    );
    assert!(
        !result
            .document()
            .relations
            .iter()
            .any(|relation| relation.predicate == rootlight_ir::RelationPredicate::RefersTo)
    );
}

#[test]
fn markdown_lua_binding_artifacts_rebind_exact_relations() {
    let source = "~~~lua\nlocal value = 1\nreturn value\n~~~\n\n~~~lua\nlocal value = 2\nreturn value\n~~~\n";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, MARKDOWN);
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let changed = fixture.next_generation();
    let next = request(&changed.snapshot, &changed.source, MARKDOWN, &budget);
    let replay = analyzer
        .analyze_from_artifact(
            &next,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let fresh = analyze(&analyzer, &next, &ExtensionSupport::default());
    assert_eq!(replay.document(), fresh.document());
    assert_eq!(replay.report(), fresh.report());
    let references: Vec<_> = first
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.syntax_kind == "lua.identifier.reference")
        .collect();
    assert_eq!(references.len(), 2);
    assert_ne!(references[0].target, references[1].target);
    for occurrence in references {
        assert!(matches!(
            occurrence.target,
            OccurrenceTarget::Resolved { .. }
        ));
        let current = replay
            .document()
            .occurrences
            .iter()
            .find(|item| {
                item.syntax_kind == occurrence.syntax_kind
                    && item.source.span() == occurrence.source.span()
            })
            .unwrap();
        assert_eq!(current.target, occurrence.target);
        assert_eq!(current.source.generation(), changed.source.generation());
    }
    let relations: Vec<_> = replay
        .document()
        .relations
        .iter()
        .filter(|relation| relation.predicate == rootlight_ir::RelationPredicate::RefersTo)
        .collect();
    assert_eq!(relations.len(), 2);
    for relation in relations {
        assert_eq!(
            relation.evidence.source.as_ref().unwrap().generation(),
            changed.source.generation()
        );
    }
}

#[test]
fn markdown_classic_basic_remains_source_bound_without_inventing_a_dialect() {
    let source =
        "~~~visual-basic-classic\nAttribute VB_Name = \"Meter\"\nSub Run()\nEnd Sub\n~~~\n";
    let result = output(source);
    let document = result.document();
    for name in ["Meter", "Run"] {
        assert!(
            document.entities.iter().any(|entity| {
                entity.language == "visual-basic-classic" && entity.canonical_name == name
            }),
            "missing {name}"
        );
    }
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.language == "vba")
    );
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "markdown-embedded-analysis-unavailable")
    );
    let gap = document
        .skipped_regions
        .iter()
        .find(|gap| gap.detail == "visual-basic-dialect-unproven")
        .unwrap();
    let start = usize::try_from(gap.source.span().start_byte()).unwrap();
    let end = usize::try_from(gap.source.span().end_byte()).unwrap();
    assert!(source[start..end].contains("Attribute VB_Name = \"Meter\""));
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
}

#[test]
fn markdown_udt_fields_stay_bound_to_each_example_type() {
    let mut source = "# Types\n\n".to_owned();
    let mut examples = Vec::new();
    for language in ["vba", "visual-basic-classic"].into_iter().cycle().take(12) {
        let start = source.len();
        source.push_str(&format!("~~~{language}\nPrivate Type Coordinate\nX As Long\nEnd Type\nSub Run(ByRef point As Coordinate)\npoint.X = 1\nEnd Sub\n~~~\n\n"));
        examples.push((start, source.len(), language));
    }
    let result = output(&source);
    let mut identities = BTreeSet::new();
    for (start, end, language) in examples {
        let local = |span: SourceSpan| {
            usize::try_from(span.start_byte()).unwrap() >= start
                && usize::try_from(span.end_byte()).unwrap() <= end
        };
        let field = result
            .document()
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Field
                    && entity.canonical_name == "X"
                    && local(entity.evidence.source.as_ref().unwrap().span())
            })
            .unwrap();
        assert_eq!(field.language, language);
        identities.insert(field.id);
        let site = result
            .document()
            .occurrences
            .iter()
            .find(|site| {
                site.syntax_kind == "vba.let_member.reference" && local(site.source.span())
            })
            .unwrap();
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: field.id });
        assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
    }
    assert_eq!(identities.len(), 12);
}

#[test]
fn markdown_classic_and_vba_examples_keep_separate_languages_and_bindings() {
    let body =
        "Attribute VB_Name = \"Meter\"\nSub Run(ByVal value As Long)\nvalue = value + 1\nEnd Sub\n";
    let mut source = "# Examples λ\r\n\r\n".to_owned();
    let mut spans = Vec::new();
    for label in ["visual-basic-classic", "vba", "visual-basic-classic"]
        .into_iter()
        .cycle()
        .take(40)
    {
        let start = source.len();
        source.push_str(&format!(
            "~~~{label}\r\n{}~~~\r\n\r\n",
            body.replace('\n', "\r\n")
        ));
        spans.push((start, source.len(), label));
    }
    let result = output(&source);
    let document = result.document();
    let mut parameters = BTreeSet::new();
    for (start, end, label) in spans {
        let local = |span: SourceSpan| {
            usize::try_from(span.start_byte()).unwrap() >= start
                && usize::try_from(span.end_byte()).unwrap() <= end
        };
        let parameter = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == "value"
                    && local(entity.evidence.source.as_ref().unwrap().span())
            })
            .unwrap();
        assert_eq!(parameter.language, label);
        parameters.insert(parameter.id);
        let references: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && local(site.source.span())
                    && site.syntactic_text_hash == content_hash(b"value")
            })
            .collect();
        assert_eq!(references.len(), 2);
        for site in references {
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: parameter.id
                }
            );
            assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
        }
        assert_eq!(
            document
                .skipped_regions
                .iter()
                .filter(|gap| {
                    gap.detail == "visual-basic-dialect-unproven" && local(gap.source.span())
                })
                .count(),
            usize::from(label == "visual-basic-classic")
        );
    }
    assert_eq!(parameters.len(), 40);
}

#[test]
fn markdown_classic_class_replay_preserves_quoted_host_ranges_and_instance_targets() {
    let body = "VERSION 1.0 CLASS\nAttribute VB_Name = \"Holder\"\nSub Run(ByVal target As Variant)\nSet target = Me\nEnd Sub\n";
    let source = format!("~~~visual-basic-classic\n{body}~~~\n")
        .lines()
        .map(|line| format!("> {line}\r\n"))
        .collect::<String>();
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, MARKDOWN);
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let (result, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let document = result.document();
    let class = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Holder")
        .unwrap();
    assert_eq!(class.language, "visual-basic-classic");
    let start = u64::try_from(source.find("Me").unwrap()).unwrap();
    let instance = document
        .occurrences
        .iter()
        .find(|site| site.source.span().start_byte() == start)
        .unwrap();
    assert_eq!(
        instance.target,
        OccurrenceTarget::Resolved { symbol: class.id }
    );
    assert_eq!(instance.source.span().end_byte(), start + 2);
    assert_eq!(
        instance.source.content_hash(),
        content_hash(source.as_bytes())
    );
    let changed = fixture.next_generation();
    let next = request(&changed.snapshot, &changed.source, MARKDOWN, &budget);
    let replay = analyzer
        .analyze_from_artifact(
            &next,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let (fresh, _) = analyzer
        .analyze_and_capture(
            &next,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(replay.document(), fresh.document());
    assert_eq!(replay.report(), fresh.report());
    for gap in replay
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "visual-basic-dialect-unproven")
    {
        assert_eq!(gap.source.generation(), changed.source.generation());
    }
}

#[test]
fn markdown_classic_parse_and_range_limits_keep_scoped_gaps() {
    let source =
        "~~~visual-basic-classic\nSub Broken(\n~~~\n\n~~~vba\nSub Healthy()\nEnd Sub\n~~~\n";
    let full = output(source);
    assert!(
        full.document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "Healthy" && entity.language == "vba")
    );
    let gap = full
        .document()
        .skipped_regions
        .iter()
        .find(|gap| gap.detail == "markdown-code-parse-unavailable")
        .unwrap();
    assert_eq!(gap.reason, SkippedRegionReason::ParseError);
    assert!(
        usize::try_from(gap.source.span().end_byte()).unwrap()
            < source.find("Sub Healthy").unwrap()
    );
    let dialect = full
        .document()
        .skipped_regions
        .iter()
        .find(|gap| gap.detail == "visual-basic-dialect-unproven")
        .unwrap();
    assert_eq!(dialect.source.span(), gap.source.span());
    let defaults = limits();
    let budget = AnalysisLimits::new(
        defaults.max_source_bytes(),
        defaults.max_syntax_nodes(),
        defaults.max_syntax_depth(),
        0,
        defaults.max_reported_memory_bytes(),
        defaults.syntax_stream().clone(),
        defaults.ir_stream().clone(),
        defaults.ir().clone(),
    )
    .unwrap();
    let provider = Arc::new(provider());
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let limited = analyze(
        &analyzer(&provider, MARKDOWN),
        &request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget),
        &ExtensionSupport::default(),
    );
    assert!(
        !limited
            .document()
            .entities
            .iter()
            .any(|entity| matches!(entity.language.as_str(), "vba" | "visual-basic-classic"))
    );
    assert_eq!(
        limited
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "markdown-code-budget-unavailable"
                && gap.reason == SkippedRegionReason::ResourceLimit)
            .count(),
        2
    );
}

#[test]
fn markdown_classic_identity_partition_retains_language_provenance() {
    let source = format!(
        "~~~visual-basic-classic\nAttribute VB_Name = \"Meter\"\nSub Run()\n{}End Sub\n~~~\n",
        "unknown = another\n".repeat(100)
    );
    let provider = Arc::new(provider());
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let defaults = limits();
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &defaults);
    let demand = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let budget = limits_with_syntax_records(demand + 8);
    let result = analyze(
        &analyzer(&provider, MARKDOWN),
        &request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget),
        &ExtensionSupport::default(),
    );
    assert!(
        result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "Run"
                && entity.language == "visual-basic-classic")
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.language == "vba")
    );
    assert!(
        result
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-extraction-limit")
    );
    assert_eq!(
        result
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "visual-basic-dialect-unproven")
            .count(),
        1
    );
}

#[test]
fn markdown_code_labels_require_declared_languages_without_content_inference() {
    for (label, supported) in [
        ("rust", true),
        ("rs", true),
        ("", false),
        ("text", false),
        ("rusty", false),
        ("rust&#32;", false),
    ] {
        let source = format!("~~~{label}\nfn example() {{}}\n~~~\n");
        let result = output(&source);
        assert_eq!(
            result
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Function
                    && entity.canonical_name == "example"),
            supported,
            "{label}"
        );
        assert_eq!(
            result
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "markdown-embedded-analysis-unavailable"),
            !supported,
            "{label}"
        );
    }
}

#[test]
fn markdown_independent_fences_reuse_fragment_capacity_with_exact_sources() {
    let source = format!(
        "# Examples λ😀\r\n\r\n{}",
        (0..40)
            .map(|index| format!("~~~rust\r\nfn example_{index}() {{}}\r\n~~~\r\n\r\n"))
            .collect::<String>()
    );
    let result = output(&source);
    let functions: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function)
        .collect();
    assert_eq!(functions.len(), 40);
    assert!(
        !result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| { gap.detail == "markdown-code-budget-unavailable" })
    );
    for index in 0..40 {
        let name = format!("example_{index}");
        let function = functions
            .iter()
            .find(|entity| entity.canonical_name == name)
            .unwrap();
        let definition = result
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.role == OccurrenceRole::Definition
                    && occurrence.target
                        == OccurrenceTarget::Resolved {
                            symbol: function.id,
                        }
            })
            .unwrap();
        let span = definition.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some(name.as_str())
        );
        assert_eq!(
            definition.source.content_hash(),
            content_hash(source.as_bytes())
        );
        assert_eq!(
            definition.syntactic_text_hash,
            content_hash(name.as_bytes())
        );
    }
}

#[test]
fn markdown_foreign_code_reuses_range_capacity_after_native_paragraphs() {
    let source = format!(
        "{}{}",
        "Paragraph.\n\n".repeat(31),
        (0..33)
            .map(|index| format!("~~~rust\nfn item_{index}() {{}}\n~~~\n\n"))
            .collect::<String>()
    );
    let result = output(&source);
    let names: BTreeSet<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function)
        .map(|entity| entity.canonical_name.as_str())
        .collect();
    assert_eq!(names.len(), 33);
    assert!(names.contains("item_0"));
    assert!(names.contains("item_32"));
    let gaps: Vec<_> = result
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "markdown-code-budget-unavailable")
        .collect();
    assert!(gaps.is_empty());
}

#[test]
fn markdown_fragment_overflow_stays_scoped_to_one_fence() {
    let source = format!(
        "> ~~~rust\n> fn blocked() {{\n{}> }}\n> ~~~\n\n~~~rust\nfn healthy() {{}}\n~~~\n",
        "> let value = 1;\n".repeat(33)
    );
    let result = output(&source);
    let names: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function)
        .map(|entity| entity.canonical_name.as_str())
        .collect();
    assert_eq!(names, ["healthy"]);
    let gaps: Vec<_> = result
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "markdown-code-budget-unavailable")
        .collect();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, SkippedRegionReason::ResourceLimit);
    assert_eq!(
        gaps[0].source.content_hash(),
        content_hash(source.as_bytes())
    );
    assert!(
        usize::try_from(gaps[0].source.span().end_byte()).unwrap()
            < source.find("fn healthy").unwrap()
    );
}

#[test]
fn markdown_sequential_fences_preserve_document_node_and_disabled_range_limits() {
    let source = (0..40)
        .map(|index| format!("~~~rust\nfn item_{index}() {{}}\n~~~\n\n"))
        .collect::<String>();
    let full = output(&source);
    let defaults = limits();
    let provider = Arc::new(provider());
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    for (nodes, ranges) in [
        (
            full.report().resources().syntax_nodes() - 16,
            defaults.max_embedded_ranges(),
        ),
        (defaults.max_syntax_nodes(), 0),
    ] {
        let budget = AnalysisLimits::new(
            defaults.max_source_bytes(),
            nodes,
            defaults.max_syntax_depth(),
            ranges,
            defaults.max_reported_memory_bytes(),
            defaults.syntax_stream().clone(),
            defaults.ir_stream().clone(),
            defaults.ir().clone(),
        )
        .unwrap();
        let result = analyze(
            &analyzer(&provider, MARKDOWN),
            &request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget),
            &ExtensionSupport::default(),
        );
        validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        let count = result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .count();
        assert!(result.report().resources().syntax_nodes() <= nodes);
        if ranges == 0 {
            assert_eq!(count, 0);
        } else {
            assert!(count > 0 && count < 40);
        }
        assert!(result.document().skipped_regions.iter().any(|gap| {
            gap.detail == "markdown-code-budget-unavailable"
                && gap.reason == SkippedRegionReason::ResourceLimit
        }));
    }
}

#[test]
fn markdown_code_parse_errors_preserve_healthy_neighboring_examples() {
    let source = "~~~rust\nfn broken( {\n~~~\n\n~~~rust\nfn healthy() {}\n~~~\n";
    let result = output(source);
    assert!(result.document().entities.iter().any(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "healthy"));
    let gap = result
        .document()
        .skipped_regions
        .iter()
        .find(|gap| gap.detail == "markdown-code-parse-unavailable")
        .unwrap();
    assert_eq!(gap.reason, SkippedRegionReason::ParseError);
    let span = gap.source.span();
    assert_eq!(
        &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()],
        "~~~rust\nfn broken( {\n~~~\n"
    );
}

#[test]
fn markdown_fenced_definitions_match_standalone_language_evidence() {
    let provider = Arc::new(provider());
    let budget = limits();
    let cases: Vec<_> = CASES
        .into_iter()
        .chain([
            CSS_CASE,
            LanguageCase {
                name: "jsonnet", path: "written.jsonnet", frontend: "tree-sitter-jsonnet-0.0.1",
                source: include_str!("../fixtures/jsonnet/primitives.jsonnet"),
                generated: false, body_before: "", body_after: "",
            },
            LanguageCase {
                name: "llvm", path: "written.ll", frontend: "tree-sitter-llvm-1.1.0",
                source: include_str!("../fixtures/llvm/primitives.ll"),
                generated: false, body_before: "", body_after: "",
            },
            LanguageCase {
                name: "slang", path: "shader.slang", frontend: "tree-sitter-slang-0.3.1",
                source: include_str!("../fixtures/slang/primitives.slang"),
                generated: false, body_before: "", body_after: "",
            },
            LanguageCase {
                name: "svelte", path: "view.svelte", frontend: "tree-sitter-svelte-ng-1.0.2",
                source: include_str!("../fixtures/svelte/primitives.svelte"),
                generated: false, body_before: "", body_after: "",
            },
            LanguageCase {
                name: "starlark", path: "written.bzl", frontend: "tree-sitter-starlark-1.3.0",
                source: include_str!("../fixtures/starlark/primitives.bzl"),
                generated: false, body_before: "", body_after: "",
            },
            JSON_CASE,
            jsonc_native::JSONC,
            gyp_native::GYP,
            LanguageCase {
                name: "abap",
                path: "native/interface.abap",
                frontend: "tree-sitter-abap-0.1.0",
                source: "iNtErFaCe ZiF_Mixed PuBlIc. mEtHoDs ReNdEr. eNdInTeRfAcE.",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "actionscript",
                path: "src/IHook.as",
                frontend: "tree-sitter-actionscript-0.1.0",
                source: "package api { public class Owner { public function run():void { function nested():void {} } public function get value():String { return \"written\"; } public function set value(next:String):void { trace(next); } } public function free():void {} public interface IValue { function get value():String; function set value(next:String):void; } }",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "hack",
                path: "src/Node.hack",
                frontend: "tree-sitter-hack-0.0.4",
                source: "namespace First; interface Contract { public function read(): void; } class Owner { public function __construct() {} public function run(): void { foreach (vec[1] as $item) { $this->run(); } } } namespace Second; function utility(): void {}",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "handlebars",
                path: "written.hbs",
                frontend: "handlebars-native-source",
                source: "{{item.name}}{{#each values as |item|}}{{{item.name}}}{{#with item.value as |item|}}{{~{item.name}~}}{{/with}}{{#noop}}{{{item.name}}}{{/noop}}{{item.name}}{{/each}}{{item.name}}",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "n3",
                path: "src/rules.n3",
                frontend: "tree-sitter-n3-0.1.0",
                source: "@prefix var: <urn:vars:> .\r\n{ @forAll <#X>, var:y . <#X> var:p var:y . } => { @forSome <#X> . <#X> var:q true . } .\r\n{ @forAll <#X> . <#X> var:p false . } <= { @forSome <#X> . <#X> var:q false . } .\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "nu",
                path: "written.nu",
                frontend: "nushell-native-source",
                source: "def \"complete task\" [] { [] }\ndef \"launch task\" [ticket: string@\"complete task\"] { do {|other| print $ticket } }\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "sparql",
                path: "src/query.rq",
                frontend: "tree-sitter-sparql-0.1.0",
                source: "PREFIX ex: <urn:example:>\r\nSELECT ?ordinary (1 AS # comment\r\n ?same) WHERE { BIND(\"AS ?fake\" AS ?inner) { SELECT (3 AS ?same) WHERE {} } ?s ex:p ?ordinary . }\r\nSELECT (4 AS $same) WHERE {}\r\nSELECT (5 AS ?0) WHERE { BIND(6 AS $1) }\r\n# SELECT (0 AS ?commented) WHERE {}\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "trig",
                path: "src/written.trig",
                frontend: "tree-sitter-trig-0.2.0",
                source: "@prefix ex: <https://example.test/> .\nGRAPH ex:g { ex:s ex:p ex:o . }\nex:g { ex:s ex:p ex:o }\n_:blank { }\n[] { }\n{ ex:s ex:p ex:o }\n{ }\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "turtle",
                path: "src/written.ttl",
                frontend: "tree-sitter-turtle-0.2.0",
                source: "@prefix ex: <https://first.example/> .\nPREFIX ex: <https://second.example/>\n@prefix : <https://default.example/> .\nex:s ex:p ex:o .\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "typespec",
                path: "src/written.tsp",
                frontend: "tree-sitter-typespec-0.0.1",
                source: "// 🌐 physical byte offsets\r\nnamespace Sample.Models;\r\nmodel First { value: string; }\r\nmodel Second { value?: string; }\r\ninterface Store { read(id: string): First; copy is Store.read; }\r\nop read(id: string): First;\r\nop copy is read;\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "vento",
                path: "native/template.vto",
                frontend: "tree-sitter-vento-0.21.0",
                source: "{{ function greet(name = \"x\") }}{{ set message = name }}{{ message |> toUpperCase }}{{ /function }}",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "visual-basic-dotnet",
                path: "native/original.vb",
                frontend: "tree-sitter-vbnet-0.3.0",
                source: "Public Class Owner\n<StructLayout(LayoutKind.Sequential)>\nPublic Class Child\nPublic Value As Integer\nEnd Class\nPublic Shared Function Check(ByVal handle As Integer) As <MarshalAs(UnmanagedType.Bool)> Boolean\nReturn True\nEnd Function\nEnd Class\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "q",
                path: "written.q",
                frontend: "tree-sitter-q-0.2.12",
                source: "owned:{[value](string value)}\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "coq",
                path: "src/written.v",
                frontend: "tree-sitter-rocq-0.2.0",
                source: "Definition written := 0.\n",
                generated: false,
                body_before: "0",
                body_after: "1",
            },
            LanguageCase {
                name: "v",
                path: "src/written.v",
                frontend: "tree-sitter-v-0.0.6",
                source: "module written\nstruct Box { value int }\nfn read(value int) int { return value + 1 }\n",
                generated: false,
                body_before: "value + 1",
                body_after: "value + 2",
            },
            LanguageCase { name: "verilog", path: "src/written.v", frontend: "tree-sitter-verilog-0.4.1", source: "module Written; wire value; endmodule\n", generated: false, body_before: "wire value", body_after: "wire other" },
            LanguageCase { name: "systemverilog", path: "src/written.sv", frontend: "tree-sitter-systemverilog-0.4.1", source: "module Written; wire value; endmodule\n", generated: false, body_before: "wire value", body_after: "wire other" },
            LanguageCase {
                name: "eiffel",
                path: "src/written.e",
                frontend: "tree-sitter-eiffel-1.0.0",
                source: "class BOX\nfeature\n value: INTEGER\nend\n",
                generated: false,
                body_before: "INTEGER",
                body_after: "STRING",
            },
            LanguageCase {
                name: "julia",
                path: "src/written.jl",
                frontend: "tree-sitter-julia-0.25.0",
                source: "module Written\nfunction measure(value::Int)\n value + 1\nend\nend\n",
                generated: false,
                body_before: "value + 1",
                body_after: "value + 2",
            },
            LanguageCase {
                name: "cmake",
                path: "src/Written.cmake",
                frontend: "tree-sitter-cmake-0.7.5",
                source: "function(Written value)\nset(local ${value})\nendfunction()\n",
                generated: false,
                body_before: "${value}",
                body_after: "changed",
            },
            TOML_CASE,
            yaml_native::YAML,
            html_native::HTML,
            astro_native::ASTRO,
            sql_native::SQL,
            r_native::R,
            solidity_native::SOLIDITY,
            scala_native::SCALA,
            dart_native::DART,
            powershell_native::POWERSHELL,
            objective_c_native::OBJECTIVE_C,
            ocaml_native::OCAML,
            ocaml_native::OCAML_INTERFACE,
            nix_native::NIX,
            matlab_native::MATLAB,
            perl_native::PERL,
            groovy_native::GROOVY,
            vba_native::VBA,
            LanguageCase {
                name: "apex",
                path: "src/definitions.cls",
                frontend: "tree-sitter-sfapex-3.0.1",
                source: "public class CountBox { public Integer Add(Integer Value) { return Value+1; } }",
                generated: false,
                body_before: "Value+1",
                body_after: "Value+2",
            },
            LanguageCase {
                name: "assembly",
                path: "src/definitions.asm",
                frontend: "tree-sitter-asm-0.24.0",
                source: "Run PROC NEAR\nmov rax, 1\nRun ENDP\n",
                generated: false,
                body_before: "rax, 1",
                body_after: "rax, 2",
            },
            LanguageCase {
                name: "common-lisp",
                path: "src/definitions.lisp",
                frontend: "tree-sitter-commonlisp-0.4.1",
                source: "(defun measure (value) (+ value 1))\n",
                generated: false,
                body_before: "value 1",
                body_after: "value 2",
            },
            LanguageCase {
                name: "dtd",
                path: "src/written.dtd",
                frontend: "tree-sitter-xml-dtd-0.7.0",
                source: "<!ELEMENT root EMPTY>",
                generated: false,
                body_before: "EMPTY",
                body_after: "ANY",
            },
            LanguageCase {
                name: "fortran",
                path: "src/Example.f90",
                frontend: "tree-sitter-fortran-0.6.0",
                source: "module Geometry\n  type :: Point\n    integer :: X, Y = 2\n  end type Point\ncontains\n  function Measure(Value) result(Answer)\n    integer :: Value, Answer\n    Answer = Value\n  end function Measure\n  subroutine Store(Value)\n    integer :: Value\n    call Sink(Value)\n  end subroutine Store\nend module Geometry\n",
                generated: false,
                body_before: "Answer = Value",
                body_after: "Answer = Value + 1",
            },
            LanguageCase {
                name: "glsl",
                path: "src/written.glsl",
                frontend: "tree-sitter-glsl-0.2.0",
                source: "float Scale(float Value) { return Value + 1.0; }\n",
                generated: false,
                body_before: "Value + 1.0",
                body_after: "Value  + 2.0",
            },
            LanguageCase {
                name: "hlsl",
                path: "src/written.hlsl",
                frontend: "tree-sitter-hlsl-0.2.0",
                source: "float Scale(float Value) { return Value + 1.0; }\n",
                generated: false,
                body_before: "Value + 1.0",
                body_after: "Value  + 2.0",
            },
            LanguageCase {
                name: "pascal",
                path: "src/definitions.pas",
                frontend: "tree-sitter-pascal-0.10.2",
                source: "procedure Adjust(Value: Integer); begin Value := Value+1; end;\n",
                generated: false,
                body_before: "Value+1",
                body_after: "Value+2",
            },
            LanguageCase {
                name: "plsql",
                path: "src/Example.pkb",
                frontend: "tree-sitter-plsql-0.0.1",
                source: "create or replace package body \"Case.Name\" as\nprocedure Work$(Value# in number) as\nbegin\nnull;\nend wOrK$;\nend \"Case.Name\";\n/\n",
                generated: false,
                body_before: "null;",
                body_after: "null; null;",
            },
            LanguageCase {
                name: "sas",
                path: "src/definitions.sas",
                frontend: "tree-sitter-sas-0.4.2",
                source: "function Convert(Value); return Value+1; endsub;\n",
                generated: false,
                body_before: "Value+1",
                body_after: "Value+2",
            },
            LanguageCase {
                name: "scheme",
                path: "src/definitions.scm",
                frontend: "tree-sitter-scheme-native-local-0.24.7-1",
                source: "(define (measure value) (+ value 1))\n",
                generated: false,
                body_before: "value 1",
                body_after: "value 2",
            },
            LanguageCase {
                name: "wgsl",
                path: "src/written.wgsl",
                frontend: "tree-sitter-wgsl-0.0.9",
                source: "struct Uniforms { scale: f32, }\nalias Δ = vec2<f32>;\nvar<private> counter: i32;\n@compute @workgroup_size(1)\nfn Main() { var local: i32 = 1; counter = local; }\n",
                generated: false,
                body_before: "counter = local",
                body_after: "counter  = local",
            },
            LanguageCase {
                name: "xml",
                path: "src/written.xml",
                frontend: "tree-sitter-xml-0.7.0",
                source: "<root><item value=\"plain\"/><item value='other'>text</item></root>",
                generated: false,
                body_before: "text",
                body_after: "changed text",
            },
            LanguageCase {
                name: "haskell",
                path: "src/Example.hs",
                frontend: "tree-sitter-haskell-0.23.1",
                source: "module Example where\npick :: Int -> Int\npick 0 = 1\npick value = value\n",
                generated: false,
                body_before: "pick 0 = 1",
                body_after: "pick 0 = 2",
            },
            LanguageCase {
                name: "fsharp",
                path: "src/Example.fsx",
                frontend: "tree-sitter-fsharp-0.3.12",
                source: "module Example\nlet pick value = value + 1\n",
                generated: false,
                body_before: "value + 1",
                body_after: "value + 2",
            },
            LanguageCase {
                name: "fsharp-signature",
                path: "src/Example.fsi",
                frontend: "tree-sitter-fsharp-signature-0.3.12",
                source: "module Example\nval pick : int -> int\n",
                generated: false,
                body_before: "int -> int",
                body_after: "int -> string",
            },
            LanguageCase {
                name: "visual-basic-classic",
                ..vba_native::VBA
            },
            LanguageCase {
                name: "cobol-fixed",
                path: "src/Example.cbl",
                frontend: "tree-sitter-cobol-fixed-0.0.1",
                source: concat!(
                    "       identification division.\n",
                    "       program-id. Example.\n",
                    "       data division.\n",
                    "       working-storage section.\n",
                    "       01 Stored pic 9.\n",
                    "       procedure division.\n",
                    "       Main.\n",
                    "       display 'first'.\n",
                    "       goback.\n",
                    "       end program Example.\n",
                ),
                generated: false,
                body_before: "display 'first'.",
                body_after: "display 'second'.",
            },
            LanguageCase {
                name: "cobol-free",
                path: "src/Example.cbl",
                frontend: "tree-sitter-cobol-free-0.0.1",
                source: concat!(
                    "identification division.\n",
                    "program-id. Example.\n",
                    "data division.\n",
                    "working-storage section.\n",
                    "01 Stored pic 9.\n",
                    "procedure division.\n",
                    "Main.\n",
                    "display 'first'.\n",
                    "goback.\n",
                    "end program Example.\n",
                ),
                generated: false,
                body_before: "display 'first'.",
                body_after: "display 'second'.",
            },
            LanguageCase {
                name: "idris",
                path: "written.idr",
                frontend: "tree-sitter-idris-0.0.1",
                source: "-- marker λ😀\r\nglobal : Type\r\nglobal = Type\r\nreader : Type\r\nreader = global\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "lean",
                path: "written.lean",
                frontend: "tree-sitter-lean-0.2.0",
                source: "-- marker λ😀\r\ndef owned (value : Nat) := value\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "sed",
                path: "written.sed",
                frontend: "tree-sitter-gsed-0.4.0",
                source: "# marker λ😀\r\n:entry\r\nb entry\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "wolfram",
                path: "written.wl",
                frontend: "tree-sitter-wolfram-0.0.1",
                source: "(* marker λ😀 *)\r\nowned[value_String] := Module[{}, external[value]];\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "pug",
                path: "written.pug",
                frontend: "tree-sitter-pug-0.0.1",
                source: "// marker λ😀\r\ninput(type='text', disabled)\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "coffeescript",
                path: "written.coffee",
                frontend: "tree-sitter-coffeescript-1.0.0",
                source: "# marker λ😀\r\nclass Written\r\n  measure: ->\r\n    value = 1\r\n    value\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "dockerfile",
                path: "Dockerfile",
                frontend: "tree-sitter-dockerfile-0.2.0",
                source: "# marker λ😀\r\nFROM scratch AS written\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "meson",
                path: "meson.build",
                frontend: "tree-sitter-meson-1.0.0",
                source: "# marker λ😀\r\nitems = [1]\r\nforeach item : items\r\nendforeach\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "gdscript",
                path: "written.gd",
                frontend: "tree-sitter-gdscript-6.1.0",
                source: "# marker λ😀\r\nclass_name Written\r\nfunc measure():\r\n    return 1\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "chapel",
                path: "written.chpl",
                frontend: "tree-sitter-chapel-0.0.1",
                source: "// marker λ😀\r\nmodule Written { proc measure(value: int) { return value; } }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "qsharp",
                path: "written.qs",
                frontend: "tree-sitter-qsharp-0.2.0",
                source: "// marker λ😀\r\nnamespace Written { operation Measure(value : Int) : Unit { External(value); } }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "standard-ml",
                path: "written.sml",
                frontend: "tree-sitter-sml-0.25.0",
                source: "(* marker λ😀 *)\r\nfun measure value = value;\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "webassembly",
                path: "written.wat",
                frontend: "tree-sitter-wat-0.1.0",
                source: "(; marker λ😀 ;)\r\n(module $written (func $measure (param $value i32) local.get $value))\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "mojo",
                path: "written.mojo",
                frontend: "tree-sitter-mojo-0.25.0",
                source: "# marker λ😀\r\nstruct Written:\r\n    var value: Int\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "ring",
                path: "written.ring",
                frontend: "tree-sitter-ring-1.1.1",
                source: "# marker λ😀\r\nclass Written\r\nfunc measure value { consume(value) }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "hare",
                path: "written.ha",
                frontend: "tree-sitter-hare-1.0.0",
                source: "// marker λ😀\r\nfn target() void = {};\r\nfn caller() void = { target(); };\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "haxe",
                path: "written.hx",
                frontend: "tree-sitter-haxe-0.13.0",
                source: "// marker λ😀\r\nclass Written { static function measure() { var value = 1; consume(value); } }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "qml",
                path: "measurement.qml",
                frontend: "tree-sitter-qmljs-0.3.1",
                source: "// marker λ😀\r\nimport QtQuick\r\nItem { id: root; property int value: 1; function measure() { return value; } }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "modelica",
                path: "measurement.mo",
                frontend: "tree-sitter-modelica-0.0.1",
                source: "// marker λ😀\r\nwithin Neutral;\r\nfunction measure\r\n input Real value;\r\n output Real result;\r\nalgorithm\r\n result := value;\r\nend measure;\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "json-schema",
                path: "measurement.schema.json",
                frontend: "tree-sitter-json-0.24.8",
                source: r##"{"$schema":"https://json-schema.org/draft/2020-12/schema","description":"marker λ😀","$defs":{"Measurement":{"type":"object","properties":{"value":{"type":"number"}}}},"properties":{"result":{"$ref":"#/$defs/Measurement"}}}"##,
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "ada",
                path: "sample.adb",
                frontend: "tree-sitter-ada-0.9.1",
                source: "-- marker \u{03bb}\u{1f600}\r\nprocedure Sample is begin null; end Sample;\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "hcl",
                path: "source.tf",
                frontend: "tree-sitter-hcl-1.2.0",
                source: "# marker \u{03bb}\u{1f600}\r\nwritten = { nested = 1 }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "d",
                path: "source.d",
                frontend: "tree-sitter-d-0.8.2",
                source: "// marker \u{03bb}\u{1f600}\r\nmodule sample; void measure(int value) {}\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "zig",
                path: "source.zig",
                frontend: "tree-sitter-zig-1.1.2",
                source: "// marker \u{03bb}\u{1f600}\r\npub fn written() void { var value: u8 = 1; _ = &value; }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "crystal",
                path: "source.cr",
                frontend: "tree-sitter-crystal-0.0.1",
                source: "# marker \u{03bb}\u{1f600}\r\nclass Written\r\n  def value\r\n    1\r\n  end\r\nend\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "cue",
                path: "source.cue",
                frontend: "tree-sitter-cue-0.2.0",
                source: "// marker \u{03bb}\u{1f600}\r\npackage sample\r\nparent: {child: string}\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "pony",
                path: "source.pony",
                frontend: "tree-sitter-pony-0.0.3",
                source: "// marker \u{03bb}\u{1f600}\r\nclass Written\r\n  fun ref value(): U32 => 1\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "fish",
                path: "source.fish",
                frontend: "tree-sitter-fish-3.7.0",
                source: "# marker \u{03bb}\u{1f600}\r\nfunction measure\r\n echo value\r\nend\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "nim",
                path: "source.nim",
                frontend: "tree-sitter-nim-0.6.2",
                source: "# marker \u{03bb}\u{1f600}\r\nproc measure(value: int): int = value\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "clojure",
                path: "written.clj",
                frontend: "tree-sitter-clojure-0.0.8",
                source: "; marker λ😀\r\n(ns written) (defn measure [value] value)\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "racket",
                path: "written.rkt",
                frontend: "tree-sitter-racket-0.25.0",
                source: "#lang racket/base\n; marker λ😀\r\n(define (measure value) value)\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "vhdl",
                path: "written.vhdl",
                frontend: "tree-sitter-vhdl-2.0.3",
                source: "-- marker λ😀\r\nentity Written is port (Clock : in bit); end Written;\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "graphql",
                path: "schema.graphql",
                frontend: "tree-sitter-graphql-0.0.1",
                source: "type Query { value: String }\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "elixir",
                path: "sample.ex",
                frontend: "tree-sitter-elixir-0.3.5",
                source: "defmodule Sample do\n def value, do: 1\nend\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "protobuf",
                path: "schema.proto",
                frontend: "tree-sitter-proto-0.0.1",
                source: "// marker λ🙂\r\nsyntax = \"proto3\"; message Record { string value = 1; }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "thrift",
                path: "schema.thrift",
                frontend: "tree-sitter-thrift-0.5.0",
                source: "// λ🙂\r\nstruct Record { 1: string value; }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
            LanguageCase {
                name: "capnp",
                path: "schema.capnp",
                frontend: "tree-sitter-capnp-1.5.0",
                source: "# marker λ😀\r\nstruct Item { value @0 :Text; }\r\n",
                generated: false,
                body_before: "",
                body_after: "",
            },
        ])
        .collect();
    // CUDA and Liquid require standalone source; RON and WESL fences are
    // explicitly left opaque by the embedded parser.
    let opaque_cases = [
        LanguageCase {
            name: "ron",
            path: "assets/written.ron",
            frontend: "tree-sitter-ron-0.2.0",
            source: "[None, (field: 1), Wrap((field: 2)), (), (field: 3)]",
            generated: false,
            body_before: "",
            body_after: "",
        },
        LanguageCase {
            name: "wesl",
            path: "src/written.wesl",
            frontend: "tree-sitter-wesl-0.1.0",
            source: "import package::math::value;\nfn apply(amount: f32) -> f32 { return amount; }\n",
            generated: false,
            body_before: "",
            body_after: "",
        },
        LanguageCase {
            name: "cuda",
            path: "src/written.cu",
            frontend: "tree-sitter-cuda-0.21.2",
            source: "__global__ void kernel(int value) {}\nvoid launch(int scalar) { int next = scalar * 2; kernel<<<1, 1>>>(next); }\n",
            generated: false,
            body_before: "scalar * 2",
            body_after: "scalar * 3",
        },
        LanguageCase {
            name: "liquid",
            path: "written.liquid",
            frontend: "tree-sitter-liquid-0.0.1",
            source: "{% comment %}marker λ😀{% endcomment %}\r\n{% for item in source %}{{ item }}{% endfor %}\r\n",
            generated: false,
            body_before: "",
            body_after: "",
        },
    ];
    let host_data_cases = [
        LanguageCase {
            name: "erb",
            path: "written.html.erb",
            frontend: "erb-native-host",
            source: include_str!(
                "../../../../tests/native-grammars/fixtures/erb/layout_render_object.erb"
            ),
            generated: false,
            body_before: "",
            body_after: "",
        },
        LanguageCase {
            name: "dql",
            path: "queries/query.json",
            frontend: "rootlight-tree-sitter-dql-0.1.0",
            source: include_str!("../../../../native-grammars/dql/tests/fixtures/suite01.dql"),
            generated: false,
            body_before: "",
            body_after: "",
        },
        LanguageCase {
            name: "ntriples",
            path: "src/written.nt",
            frontend: "rootlight-tree-sitter-ntriples-0.1.0",
            source: "_:same<https://example.test/p>\"λ😀\"@EN .\n_:same <https://example.test/p> _:same .\n",
            generated: false,
            body_before: "",
            body_after: "",
        },
        LanguageCase {
            name: "nquads",
            path: "src/written.nq",
            frontend: "rootlight-tree-sitter-nquads-0.1.0",
            source: "_:same <p:> \"λ😀\"@EN <urn:graph#fragment> .\n_:same <p:> _:same _:same .\n<s:> <p:> \"typed\"^^<urn:datatype> .\n",
            generated: false,
            body_before: "",
            body_after: "",
        },
        LanguageCase {
            name: "nquads-dgraph",
            path: "src/written.nq",
            frontend: "rootlight-tree-sitter-nquads-dgraph-0.1.0",
            source: "<alice><status>\"\\xFF\".\n<alice><follows><bob>.\n<alice><follows><bob>.\n",
            generated: false,
            body_before: "",
            body_after: "",
        },
    ];
    let host_data_languages: BTreeSet<_> = host_data_cases
        .iter()
        .map(|case| case.name.to_owned())
        .collect();
    let available_languages: BTreeSet<_> = cases.iter().map(|case| case.name.to_owned()).collect();
    let opaque_languages: BTreeSet<_> = opaque_cases
        .iter()
        .map(|case| case.name.to_owned())
        .collect();
    assert_eq!(available_languages.len(), cases.len());
    assert_eq!(opaque_languages.len(), opaque_cases.len());
    assert!(available_languages.is_disjoint(&opaque_languages));
    assert_eq!(host_data_languages.len(), host_data_cases.len());
    assert!(available_languages.is_disjoint(&host_data_languages));
    assert!(opaque_languages.is_disjoint(&host_data_languages));
    assert_eq!(
        opaque_languages,
        BTreeSet::from([
            "cuda".to_owned(),
            "liquid".to_owned(),
            "ron".to_owned(),
            "wesl".to_owned(),
        ])
    );
    let expected_languages: BTreeSet<_> = rootlight_adapter_treesitter::GrammarRegistry::audited()
        .unwrap()
        .descriptors()
        .iter()
        .filter(|descriptor| descriptor.language().as_str() != "markdown")
        .map(|descriptor| descriptor.language().as_str().to_owned())
        .collect();
    assert_eq!(
        available_languages
            .union(&opaque_languages)
            .chain(&host_data_languages)
            .cloned()
            .collect::<BTreeSet<_>>(),
        expected_languages
    );
    for case in cases {
        eprintln!("checking fenced definitions for {}", case.name);
        let fixture = Fixture::new(case, case.source.as_bytes());
        let standalone = analyze(
            &analyzer(&provider, case),
            &request(&fixture.snapshot, &fixture.source, case, &budget),
            &ExtensionSupport::default(),
        );
        let source = format!(
            "# Example\n\n~~~~~~~~{}\n{}\n~~~~~~~~\n",
            case.name, case.source
        );
        let embedded = output(&source);
        let definitions = |result: &AnalysisOutput, source: &str| {
            let mut values: Vec<_> = result
                .document()
                .occurrences
                .iter()
                .filter_map(|occurrence| {
                    if occurrence.role != OccurrenceRole::Definition {
                        return None;
                    }
                    let OccurrenceTarget::Resolved { symbol } = occurrence.target else {
                        return None;
                    };
                    let entity = result
                        .document()
                        .entities
                        .iter()
                        .find(|entity| entity.id == symbol)
                        .unwrap();
                    if entity.language != case.name {
                        return None;
                    }
                    let span = occurrence.source.span();
                    let text = &source[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()];
                    assert_eq!(
                        occurrence.syntactic_text_hash,
                        content_hash(text.as_bytes())
                    );
                    Some((entity.kind, entity.canonical_name.clone(), text.to_owned()))
                })
                .collect();
            values.sort();
            values
        };
        let expected = definitions(&standalone, case.source);
        let embedded_definitions = definitions(&embedded, &source);
        assert_eq!(embedded_definitions, expected, "{}", case.name);
        if case.name == "dtd" {
            assert!(expected.is_empty());
            assert!(embedded_definitions.is_empty());
            let body_start = source.find(case.source).unwrap();
            for (result, text, start) in [
                (&standalone, case.source, 0),
                (&embedded, source.as_str(), body_start),
            ] {
                let document = result.document();
                assert_eq!(document.files.len(), 1);
                let file = &document.files[0];
                assert_eq!(file.content_hash, content_hash(text.as_bytes()));
                assert_eq!(file.byte_length, u64::try_from(text.len()).unwrap());
                let physical_source = file.evidence.source.as_ref().unwrap();
                assert_eq!(physical_source.repository(), document.repository);
                assert_eq!(physical_source.generation(), document.generation);
                assert_eq!(physical_source.span().file(), file.id);
                assert_eq!(physical_source.content_hash(), file.content_hash);
                assert_eq!(physical_source.span().start_byte(), 0);
                assert_eq!(physical_source.span().end_byte(), file.byte_length);
                let gaps: Vec<_> = document
                    .skipped_regions
                    .iter()
                    .filter(|gap| {
                        gap.domain == FactDomain::Entities
                            && gap.detail == "dtd-structural-declaration-kind-unavailable"
                    })
                    .collect();
                assert_eq!(gaps.len(), 1);
                let gap = gaps[0];
                assert_eq!(gap.reason, SkippedRegionReason::UnsupportedConstruct);
                assert_eq!(gap.source.repository(), document.repository);
                assert_eq!(gap.source.generation(), document.generation);
                assert_eq!(gap.source.span().file(), file.id);
                assert_eq!(gap.source.content_hash(), file.content_hash);
                assert_eq!(
                    gap.source.span().start_byte(),
                    u64::try_from(start).unwrap()
                );
                assert_eq!(
                    gap.source.span().end_byte(),
                    u64::try_from(start + case.source.len()).unwrap()
                );
                assert_eq!(
                    text.get(start..start + case.source.len()),
                    Some(case.source)
                );
                assert!(document.occurrences.iter().any(|occurrence| {
                    occurrence.role == OccurrenceRole::StringEvidence
                        && occurrence.source == gap.source
                        && occurrence.syntactic_text_hash == content_hash(case.source.as_bytes())
                }));
            }
        } else {
            assert!(!expected.is_empty(), "{}", case.name);
        }
    }
    for case in host_data_cases {
        assert_host_data_markdown_case(&provider, case, &budget);
    }
    for case in opaque_cases {
        if case.name == "liquid" {
            assert_opaque_liquid_markdown_case(&provider, case, &budget);
        } else {
            assert_opaque_markdown_case(&provider, case, &budget);
        }
    }
}

fn assert_host_data_markdown_case(
    provider: &Arc<TreeSitterProvider>,
    case: LanguageCase,
    budget: &AnalysisLimits,
) {
    let fixture = Fixture::new(case, case.source.as_bytes());
    let standalone = analyze(
        &analyzer(provider, case),
        &request(&fixture.snapshot, &fixture.source, case, budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        standalone.document(),
        budget.ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let (label, native_count, typed_count) = match case.name {
        "erb" => ("erb.output_unavailable.expression", 2, 0),
        "dql" => ("dql.operation.expression", 1, 1),
        "ntriples" => ("ntriples.statement.expression", 2, 2),
        "nquads" => ("nquads.statement.expression", 3, 3),
        "nquads-dgraph" => ("nquads-dgraph.statement.expression", 3, 3),
        _ => panic!("unreviewed host/data case"),
    };
    if case.name == "erb" {
        assert!(standalone.document().entities.iter().any(|entity| {
            entity.kind == EntityKind::Module
                && entity.language == "erb"
                && entity.evidence.source.as_ref() == Some(&fixture.source)
        }));
    } else {
        let namespace = if case.name == "dql" {
            rootlight_ir::DQL_QUERY_NAMESPACE
        } else {
            rootlight_ir::RDF_STATEMENT_NAMESPACE
        };
        let envelopes: Vec<_> = standalone
            .document()
            .extensions
            .iter()
            .filter(|envelope| envelope.namespace == namespace)
            .collect();
        assert_eq!(envelopes.len(), typed_count, "{}", case.name);
        for envelope in envelopes {
            if case.name == "dql" {
                let query = rootlight_ir::decode_dql_query_envelope(envelope).unwrap();
                assert_eq!(query.source(), &fixture.source);
                query.verify_source_text(case.source).unwrap();
            } else {
                let statement = rootlight_ir::decode_rdf_statement_envelope(envelope).unwrap();
                assert_eq!(
                    statement.source().content_hash(),
                    fixture.source.content_hash()
                );
                let span = statement.source().span();
                statement
                    .verify_source_text(
                        &case.source[usize::try_from(span.start_byte()).unwrap()
                            ..usize::try_from(span.end_byte()).unwrap()],
                    )
                    .unwrap();
            }
        }
    }
    let source = format!(
        "# Example\n\n~~~~~~~~{}\n{}\n~~~~~~~~\n",
        case.name, case.source
    );
    let body_start = source.find(case.source).unwrap();
    let body_end = body_start + case.source.len();
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, budget);
    let parsed = rootlight_adapter_sdk::execute_parse(
        provider.as_ref(),
        &initial.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let captures: Vec<_> = parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == label)
        .collect();
    assert_eq!(captures.len(), native_count, "{}", case.name);
    for fact in captures {
        let span = fact.span();
        assert_eq!(span.file(), fixture.source.span().file());
        assert!(span.start_byte() >= u64::try_from(body_start).unwrap());
        assert!(span.end_byte() <= u64::try_from(body_end).unwrap());
        assert!(span.start_byte() < span.end_byte());
        let captured = &source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        assert!(case.source.contains(captured));
    }
    let embedded = analyze(
        &analyzer(provider, MARKDOWN),
        &initial,
        &ExtensionSupport::default(),
    );
    let document = embedded.document();
    validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(document.files.len(), 1);
    assert_eq!(
        document.files[0].content_hash,
        content_hash(source.as_bytes())
    );
    assert_eq!(
        document.files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    assert!(document.occurrences.iter().all(|site| {
        !(site.role == OccurrenceRole::Definition
            && site.source.span().start_byte() >= u64::try_from(body_start).unwrap()
            && site.source.span().end_byte() <= u64::try_from(body_end).unwrap())
    }));
    assert!(document.extensions.iter().all(|envelope| {
        envelope.namespace != rootlight_ir::DQL_QUERY_NAMESPACE
            && envelope.namespace != rootlight_ir::RDF_STATEMENT_NAMESPACE
    }));
    let detail = match case.name {
        "erb" => "erb-output-ruby-analysis-and-rendered-values-unavailable",
        "dql" => "markdown-dql-whole-physical-source-required",
        _ => "markdown-rdf-whole-physical-source-required",
    };
    if case.name == "erb" {
        assert!(document.skipped_regions.iter().any(|gap| {
            gap.detail == detail
                && gap.source.span().start_byte() >= u64::try_from(body_start).unwrap()
                && gap.source.span().end_byte() <= u64::try_from(body_end + 1).unwrap()
                && gap.source.content_hash() == fixture.source.content_hash()
        }));
    } else {
        let body_span = SourceSpan::new(
            fixture.source.span().file(),
            u64::try_from(body_start).unwrap(),
            u64::try_from(body_end + 1).unwrap(),
        )
        .unwrap();
        let carrier_label = format!("{}.file.module", case.name);
        let carriers: Vec<_> = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == rootlight_adapter_sdk::SyntaxFactKind::Module
                    && fact.syntax_kind().as_str() == carrier_label
            })
            .collect();
        assert_eq!(carriers.len(), 1, "{}", case.name);
        assert_eq!(carriers[0].span(), body_span);
        let body_source = SourceRef::new(
            fixture.source.repository(),
            fixture.source.generation(),
            body_span,
            fixture.source.content_hash(),
            None,
        );
        let codec_gaps: Vec<_> = document
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == detail)
            .collect();
        assert_eq!(codec_gaps.len(), 1, "{}", case.name);
        let gap = codec_gaps[0];
        assert_eq!(gap.domain, FactDomain::Extensions);
        assert_eq!(gap.reason, SkippedRegionReason::UnsupportedConstruct);
        assert_eq!(gap.source, body_source);
        assert_eq!(gap.evidence.source.as_ref(), Some(&body_source));
        assert_eq!(
            document
                .skipped_regions
                .iter()
                .filter(|gap| gap.domain == FactDomain::Extensions)
                .count(),
            1
        );
        assert!(!document.skipped_regions.iter().any(|gap| {
            gap.detail == "declaration-name-unavailable" && gap.source.span() == body_span
        }));
        let coverage: Vec<_> = embedded
            .report()
            .coverage()
            .domains()
            .iter()
            .filter(|coverage| coverage.domain() == FactDomain::Extensions)
            .collect();
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].status(), CoverageStatus::Bounded);
        assert_eq!(coverage[0].skipped(), 1);
        assert_eq!(coverage[0].discovered(), coverage[0].indexed() + 1);
    }
    for site in &document.occurrences {
        assert_eq!(site.source.content_hash(), fixture.source.content_hash());
        let span = site.source.span();
        assert_eq!(
            site.syntactic_text_hash,
            content_hash(
                &source.as_bytes()[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()]
            )
        );
    }
}

fn assert_opaque_liquid_markdown_case(
    provider: &Arc<TreeSitterProvider>,
    case: LanguageCase,
    budget: &AnalysisLimits,
) {
    assert_eq!(case.name, "liquid");
    let fixture = Fixture::new(case, case.source.as_bytes());
    let standalone = analyze(
        &analyzer(provider, case),
        &request(&fixture.snapshot, &fixture.source, case, budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        standalone.document(),
        budget.ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let document = standalone.document();
    assert_eq!(document.files.len(), 1);
    assert_eq!(
        document.files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    let written = u64::try_from(case.source.find("item in").unwrap()).unwrap();
    let used = u64::try_from(case.source.find("item }}").unwrap()).unwrap();
    let definition_span =
        SourceSpan::new(fixture.source.span().file(), written, written + 4).unwrap();
    let definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition && site.source.span() == definition_span
        })
        .collect();
    assert_eq!(definitions.len(), 1);
    let definition = definitions[0];
    let OccurrenceTarget::Resolved { symbol } = definition.target else {
        panic!("standalone Liquid item must own a Variable")
    };
    let variable = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(variable.kind, EntityKind::Variable);
    assert_eq!(variable.language, case.name);
    assert_eq!(variable.canonical_name, "item");
    assert_eq!(variable.evidence.source.as_ref(), Some(&definition.source));
    assert_eq!(definition.syntactic_text_hash, content_hash(b"item"));
    assert_eq!(definition.source.repository(), document.repository);
    assert_eq!(definition.source.generation(), document.generation);
    assert_eq!(
        definition.source.content_hash(),
        fixture.source.content_hash()
    );
    let Some(rootlight_ir::ContainerRef::Entity(owner)) = variable.container else {
        panic!("standalone Liquid item must have a module owner")
    };
    let module = document
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(module.kind, EntityKind::Module);
    assert_eq!(module.language, case.name);
    assert_eq!(
        module.container,
        Some(rootlight_ir::ContainerRef::File(
            fixture.source.span().file()
        ))
    );
    assert_eq!(module.evidence.source.as_ref(), Some(&fixture.source));
    assert_eq!(variable.provenance, module.provenance);
    assert_eq!(definition.provenance, variable.provenance);
    assert_eq!(definition.enclosing, Some(module.id));
    let provenance = document
        .provenance
        .iter()
        .find(|record| record.id == variable.provenance)
        .unwrap();
    assert_eq!(provenance.language, case.name);
    assert_eq!(provenance.frontend_version.as_deref(), Some(case.frontend));
    let read_span = SourceSpan::new(fixture.source.span().file(), used, used + 4).unwrap();
    let reads: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Read && site.source.span() == read_span)
        .collect();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].target, OccurrenceTarget::Resolved { symbol });
    assert_eq!(reads[0].syntactic_text_hash, content_hash(b"item"));
    assert_eq!(
        reads[0].source.content_hash(),
        fixture.source.content_hash()
    );

    let fence = format!("~~~~~~~~{}\n{}\n~~~~~~~~\n", case.name, case.source);
    let source = format!("# Example\n\n{fence}");
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, budget);
    let parsed = rootlight_adapter_sdk::execute_parse(
        provider.as_ref(),
        &initial.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let signatures: Vec<_> = parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == "markdown.code_block.signature")
        .collect();
    assert_eq!(signatures.len(), 1);
    assert_eq!(
        signatures[0].kind(),
        rootlight_adapter_sdk::SyntaxFactKind::Signature
    );
    let span = signatures[0].span();
    let fence_start = source.find(&fence).unwrap();
    assert_eq!(span.file(), fixture.source.span().file());
    assert_eq!(span.start_byte(), u64::try_from(fence_start).unwrap());
    assert_eq!(span.end_byte(), u64::try_from(source.len()).unwrap());
    assert_eq!(source.get(fence_start..), Some(fence.as_str()));
    assert!(
        !parsed
            .facts()
            .iter()
            .any(|fact| { fact.syntax_kind().as_str().starts_with("liquid.") })
    );
    let embedded = analyze(
        &analyzer(provider, MARKDOWN),
        &initial,
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        embedded.document(),
        budget.ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let document = embedded.document();
    assert_eq!(document.files.len(), 1);
    let file = &document.files[0];
    assert_eq!(file.content_hash, content_hash(source.as_bytes()));
    assert_eq!(file.byte_length, u64::try_from(source.len()).unwrap());
    assert_eq!(file.evidence.source.as_ref(), Some(&fixture.source));
    let gaps: Vec<_> = document
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "markdown-embedded-analysis-unavailable")
        .collect();
    assert_eq!(gaps.len(), 1);
    let gap = gaps[0];
    assert_eq!(gap.domain, FactDomain::Entities);
    assert_eq!(gap.reason, SkippedRegionReason::UnsupportedConstruct);
    assert_eq!(gap.source.span(), span);
    assert_eq!(gap.source.repository(), document.repository);
    assert_eq!(gap.source.generation(), document.generation);
    assert_eq!(gap.source.content_hash(), file.content_hash);
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| { entity.language == case.name || entity.canonical_name == "item" })
    );
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.syntax_kind.starts_with("liquid."))
    );
    assert!(
        document
            .occurrences
            .iter()
            .all(|site| site.source.content_hash() == file.content_hash)
    );
    assert!(document.relations.iter().all(|relation| {
        document
            .provenance
            .iter()
            .find(|record| record.id == relation.provenance)
            .unwrap()
            .language
            != case.name
    }));
}

fn assert_opaque_markdown_case(
    provider: &Arc<TreeSitterProvider>,
    case: LanguageCase,
    budget: &AnalysisLimits,
) {
    let fixture = Fixture::new(case, case.source.as_bytes());
    let standalone = analyze(
        &analyzer(provider, case),
        &request(&fixture.snapshot, &fixture.source, case, budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        standalone.document(),
        budget.ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let definitions: BTreeSet<_> = standalone
        .document()
        .occurrences
        .iter()
        .filter_map(|occurrence| {
            if occurrence.role != OccurrenceRole::Definition {
                return None;
            }
            let OccurrenceTarget::Resolved { symbol } = occurrence.target else {
                return None;
            };
            let entity = standalone
                .document()
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            if entity.language != case.name {
                return None;
            }
            let span = occurrence.source.span();
            let text = &case.source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()];
            assert_eq!(
                occurrence.syntactic_text_hash,
                content_hash(text.as_bytes())
            );
            Some((entity.kind, entity.canonical_name.as_str(), text))
        })
        .collect();
    assert!(!definitions.is_empty(), "{}", case.name);
    match case.name {
        "cuda" => {
            assert!(definitions.contains(&(EntityKind::Function, "kernel", "kernel")));
            assert!(definitions.contains(&(EntityKind::Function, "launch", "launch")));
        }
        "ron" => {
            assert_eq!(
                standalone
                    .document()
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.language == "ron"
                            && entity.kind == EntityKind::Property
                            && entity.canonical_name == "field"
                    })
                    .count(),
                3
            );
            assert!(definitions.contains(&(EntityKind::Property, "field", "field")));
        }
        "wesl" => {
            assert!(definitions.contains(&(EntityKind::Function, "apply", "apply")));
            assert!(definitions.contains(&(EntityKind::Parameter, "amount", "amount")));
        }
        _ => panic!("unreviewed opaque case"),
    }

    if case.name == "cuda" {
        let ranged = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(case),
            EncodingId::utf8(),
            vec![IncludedRange::new(fixture.source.span(), language(case))],
            AnalysisTier::TierD,
            build_context(),
            budget,
        )
        .unwrap();
        assert!(matches!(
            rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &ranged.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            ),
            Err(AdapterError::RejectedRequest(
                rootlight_adapter_sdk::RequestError::EmbeddedRangesUnsupported
            ))
        ));
    }

    let fence = format!("~~~~~~~~{}\n{}\n~~~~~~~~\n", case.name, case.source);
    let source = format!("# Example\n\n{fence}");
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, budget);
    let parsed = rootlight_adapter_sdk::execute_parse(
        provider.as_ref(),
        &initial.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let signatures: Vec<_> = parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == "markdown.code_block.signature")
        .collect();
    assert_eq!(signatures.len(), 1);
    assert_eq!(
        signatures[0].kind(),
        rootlight_adapter_sdk::SyntaxFactKind::Signature
    );
    let span = signatures[0].span();
    let fence_start = source.find(&fence).unwrap();
    assert_eq!(span.file(), fixture.source.span().file());
    assert_eq!(span.start_byte(), u64::try_from(fence_start).unwrap());
    assert_eq!(span.end_byte(), u64::try_from(source.len()).unwrap());
    assert_eq!(source.get(fence_start..), Some(fence.as_str()));
    assert!(!parsed.facts().iter().any(|fact| {
        fact.syntax_kind()
            .as_str()
            .starts_with(&format!("{}.", case.name))
            || (case.name == "cuda" && fact.syntax_kind().as_str().starts_with("cpp."))
    }));
    let embedded = analyze(
        &analyzer(provider, MARKDOWN),
        &initial,
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        embedded.document(),
        budget.ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let document = embedded.document();
    assert_eq!(document.files.len(), 1);
    let file = &document.files[0];
    assert_eq!(file.content_hash, content_hash(source.as_bytes()));
    assert_eq!(file.byte_length, u64::try_from(source.len()).unwrap());
    assert_eq!(file.evidence.source.as_ref(), Some(&fixture.source));
    let gaps: Vec<_> = document
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "markdown-embedded-analysis-unavailable")
        .collect();
    assert_eq!(gaps.len(), 1);
    let gap = gaps[0];
    assert_eq!(gap.domain, FactDomain::Entities);
    assert_eq!(gap.reason, SkippedRegionReason::UnsupportedConstruct);
    assert_eq!(gap.source.span(), span);
    assert_eq!(gap.source.repository(), document.repository);
    assert_eq!(gap.source.generation(), document.generation);
    assert_eq!(gap.source.content_hash(), file.content_hash);
    assert!(!document.entities.iter().any(|entity| {
        entity.language == case.name
            || (case.name == "cuda"
                && matches!(
                    entity.canonical_name.as_str(),
                    "kernel" | "launch" | "value" | "scalar" | "next"
                ))
    }));
    assert!(!document.occurrences.iter().any(|occurrence| matches!(
        occurrence.syntax_kind.as_str(),
        "cuda.kernel_launch.call" | "cuda.scalar_formal.read"
    )));
}

#[test]
fn markdown_coq_fences_keep_written_definitions_and_exact_scoped_gaps() {
    for ending in ["\n", "\r\n"] {
        let mut source = format!("# Coq examples λ😀{ending}{ending}");
        source.push_str(&format!("Definition host_decoy := 0.{ending}{ending}"));
        let mut bodies = Vec::new();
        for value in ["0", "1"] {
            source.push_str(&format!("~~~coq{ending}"));
            let start = source.len();
            source.push_str(&format!(
                "(* Definition comment_decoy := 0. *){ending}Definition résumé := {value}.{ending}"
            ));
            bodies.push(start..source.len());
            source.push_str(&format!("~~~{ending}{ending}"));
        }
        let result = output(&source);
        let document = result.document();
        let written: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.language == "coq" && entity.canonical_name == "résumé")
            .collect();
        assert_eq!(written.len(), 2);
        assert_ne!(written[0].id, written[1].id);
        assert!(
            written
                .iter()
                .all(|entity| entity.kind == EntityKind::Constant)
        );
        assert!(!document.entities.iter().any(|entity| matches!(
            entity.canonical_name.as_str(),
            "host_decoy" | "comment_decoy"
        )));
        for body in &bodies {
            let exact = |span: SourceSpan| {
                span.start_byte() == u64::try_from(body.start).unwrap()
                    && span.end_byte() == u64::try_from(body.end).unwrap()
            };
            let owners: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == "coq"
                        && entity.kind == EntityKind::Module
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| exact(source.span()))
                })
                .collect();
            assert_eq!(owners.len(), 1);
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && written.iter().any(|entity| {
                            site.target == OccurrenceTarget::Resolved { symbol: entity.id }
                        })
                        && site.source.span().start_byte() >= u64::try_from(body.start).unwrap()
                        && site.source.span().end_byte() <= u64::try_from(body.end).unwrap()
                })
                .collect();
            assert_eq!(definitions.len(), 1);
            let definition = definitions[0];
            let start = usize::try_from(definition.source.span().start_byte()).unwrap();
            let end = usize::try_from(definition.source.span().end_byte()).unwrap();
            assert_eq!(source.get(start..end), Some("résumé"));
            assert_eq!(
                definition.source.content_hash(),
                content_hash(source.as_bytes())
            );
            assert_eq!(
                definition.syntactic_text_hash,
                content_hash("résumé".as_bytes())
            );
            assert_eq!(definition.source.repository(), document.repository);
            assert_eq!(definition.source.generation(), document.generation);
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("written Coq definition must resolve to its own source entity");
            };
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(owners[0].id)
                    && edge.object == RelationEndpoint::Entity(symbol)
            }));
            for (domain, detail) in [
                (
                    FactDomain::Entities,
                    "coq-local-term-binder-projection-and-generated-declaration-coverage-incomplete",
                ),
                (
                    FactDomain::Occurrences,
                    "coq-term-pattern-tactic-and-notation-reference-surface-incomplete",
                ),
                (
                    FactDomain::Relations,
                    "coq-elaboration-typechecking-proofchecking-and-term-binding-unavailable",
                ),
            ] {
                let gaps: Vec<_> = document
                    .skipped_regions
                    .iter()
                    .filter(|gap| {
                        gap.domain == domain && gap.detail == detail && exact(gap.source.span())
                    })
                    .collect();
                assert_eq!(gaps.len(), 1, "{detail}");
                assert_eq!(
                    gaps[0].source.content_hash(),
                    content_hash(source.as_bytes())
                );
                assert_eq!(gaps[0].reason, SkippedRegionReason::UnsupportedConstruct);
            }
        }
    }
}

#[test]
fn markdown_fsharp_profiles_keep_separate_written_identities_and_coverage() {
    let fixture = concat!(
        "~~~fsharp\nmodule Shared\nlet pick value = value + 1\n~~~\n\n",
        "~~~fsharp-signature\nmodule Shared\nval pick : int -> int\n~~~\n\n",
        "~~~fsharp\nmodule Shared\nlet pick value = value + 2\n~~~\n",
    );
    for ending in ["\n", "\r\n"] {
        let source = fixture.replace('\n', ending);
        let result = output(&source);
        let document = result.document();
        let written: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.canonical_name == "pick")
            .collect();
        assert_eq!(written.len(), 3);
        assert_eq!(
            written
                .iter()
                .map(|entity| entity.id)
                .collect::<BTreeSet<_>>()
                .len(),
            3
        );
        for (language, kind, count) in [
            ("fsharp", EntityKind::Function, 2),
            ("fsharp-signature", EntityKind::Variable, 1),
        ] {
            assert_eq!(
                written
                    .iter()
                    .filter(|entity| entity.language == language && entity.kind == kind)
                    .count(),
                count
            );
        }
        for entity in written {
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
            assert_eq!(
                source.get(
                    usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()
                ),
                Some("pick")
            );
        }
        assert_eq!(
            document
                .skipped_regions
                .iter()
                .filter(|gap| {
                    gap.domain == FactDomain::Relations
                        && gap.detail == "markdown-code-semantics-unavailable"
                })
                .count(),
            3
        );
        assert!(document.relations.iter().all(|relation| matches!(
            relation.predicate,
            RelationPredicate::Contains
                | RelationPredicate::Declares
                | RelationPredicate::DefinesAt
        )));
    }
}

#[test]
fn markdown_fsharp_fragments_keep_host_spans_without_whole_file_context() {
    use rootlight_adapter_sdk::execute_parse;

    for ending in ["\n", "\r\n"] {
        let mut text = format!("# λ Examples{ending}{ending}");
        let mut bodies = Vec::new();
        for (language, body) in [
            ("fsharp", "module First\nlet pick value = value + 1\n \t\n"),
            (
                "fsharp-signature",
                "module Contracts\nval pick: int -> int\n \t\n",
            ),
            ("fsharp", " \t\n"),
            ("fsharp-signature", ""),
        ] {
            text.push_str(&format!("~~~{language}{ending}"));
            let start = text.len();
            text.push_str(&body.replace('\n', ending));
            bodies.push(start..text.len());
            text.push_str(&format!("~~~{ending}{ending}"));
        }
        for encoding in ["utf-8", "utf-16le", "utf-16be"] {
            let mut bytes = match encoding {
                "utf-8" => Vec::new(),
                "utf-16le" => vec![0xff, 0xfe],
                "utf-16be" => vec![0xfe, 0xff],
                _ => unreachable!(),
            };
            if encoding == "utf-8" {
                bytes.extend_from_slice(text.as_bytes());
            } else {
                for unit in text.encode_utf16() {
                    bytes.extend_from_slice(&if encoding == "utf-16le" {
                        unit.to_le_bytes()
                    } else {
                        unit.to_be_bytes()
                    });
                }
            }
            let physical_offset = |offset| {
                if encoding == "utf-8" {
                    offset
                } else {
                    2 + 2 * text.get(..offset).unwrap().encode_utf16().count()
                }
            };
            let body_spans = bodies
                .iter()
                .map(|body| physical_offset(body.start)..physical_offset(body.end))
                .collect::<Vec<_>>();
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, MARKDOWN);
            let fixture = Fixture::new(MARKDOWN, &bytes);
            let budget = limits();
            let initial = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
                language(MARKDOWN),
                EncodingId::new(encoding).unwrap(),
                Vec::new(),
                AnalysisTier::TierD,
                build_context(),
                &budget,
            )
            .unwrap()
            .with_generated_status(false);
            let parsed = execute_parse(
                provider.as_ref(),
                &initial.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            assert!(!parsed.facts().iter().any(|fact| matches!(
                fact.syntax_kind().as_str(),
                "fsharp.qualified_context.expression" | "fsharp.signature_context.expression"
            )));
            for fact in parsed
                .facts()
                .iter()
                .filter(|fact| fact.syntax_kind().as_str().starts_with("fsharp."))
            {
                let start = usize::try_from(fact.span().start_byte()).unwrap();
                let end = usize::try_from(fact.span().end_byte()).unwrap();
                assert!(
                    body_spans
                        .iter()
                        .any(|body| body.start <= start && end <= body.end),
                    "{encoding}: {:?}",
                    fact
                );
            }
            let required = provider
                .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
                .unwrap();
            let artifact = analyzer.prepare_artifact(&initial, &deadline()).unwrap();
            assert_eq!(
                artifact.required_syntax_fact_count(&deadline()).unwrap(),
                required
            );
            assert_eq!(artifact.syntax_fact_count(), parsed.facts().len());
            let prepared = analyzer
                .analyze_prepared_artifact(
                    &initial,
                    &artifact,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
            let fresh = analyze(&analyzer, &initial, &ExtensionSupport::default());
            assert_eq!(prepared.document(), fresh.document());
            assert_eq!(prepared.report(), fresh.report());
            validate_ir_document(
                prepared.document(),
                budget.ir(),
                &ExtensionSupport::default(),
            )
            .unwrap();
            let values = prepared
                .document()
                .entities
                .iter()
                .filter(|entity| entity.canonical_name == "pick")
                .collect::<Vec<_>>();
            assert_eq!(values.len(), 2, "{encoding}");
            for (profile, kind) in [
                ("fsharp", EntityKind::Function),
                ("fsharp-signature", EntityKind::Variable),
            ] {
                let value = values
                    .iter()
                    .find(|entity| entity.language == profile)
                    .unwrap();
                assert_eq!(value.kind, kind);
                let definition = prepared
                    .document()
                    .occurrences
                    .iter()
                    .find(|occurrence| {
                        occurrence.role == OccurrenceRole::Definition
                            && occurrence.target
                                == (OccurrenceTarget::Resolved { symbol: value.id })
                    })
                    .unwrap();
                assert_eq!(
                    definition.source.content_hash(),
                    fixture.snapshot.content_hash()
                );
                assert_eq!(definition.source.generation(), fixture.source.generation());
                let span = definition.source.span();
                let start = usize::try_from(span.start_byte()).unwrap();
                let end = usize::try_from(span.end_byte()).unwrap();
                assert!(
                    body_spans
                        .iter()
                        .any(|body| body.start <= start && end <= body.end)
                );
                let expected = if encoding == "utf-8" {
                    b"pick".to_vec()
                } else {
                    "pick"
                        .encode_utf16()
                        .flat_map(|unit| {
                            if encoding == "utf-16le" {
                                unit.to_le_bytes()
                            } else {
                                unit.to_be_bytes()
                            }
                        })
                        .collect()
                };
                assert_eq!(bytes.get(start..end), Some(expected.as_slice()));
            }
            assert!(prepared.document().skipped_regions.iter().any(|gap| {
                gap.domain == FactDomain::Relations
                    && gap.detail == "markdown-code-semantics-unavailable"
            }));
        }
    }
}

#[test]
fn markdown_objective_c_preserves_unary_dispatch_signatures() {
    let source = "~~~objective-c\n@interface Sample\n- (int)value;\n+ (int)value;\n@end\n~~~\n";
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let request = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let parsed = rootlight_adapter_sdk::execute_parse(
        &provider(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let signatures: Vec<_> = parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == "objective_c.method.signature")
        .collect();
    assert_eq!(signatures.len(), 2, "{signatures:?}");
    for signature in &signatures {
        let parent = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == signature.parent())
            .unwrap();
        assert_eq!(
            parent.syntax_kind().as_str(),
            "objective_c.method.declaration",
            "{signature:?}; {parent:?}"
        );
    }
    let definitions: Vec<_> = parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == "objective_c.method.definition")
        .collect();
    for definition in definitions {
        let parts: Vec<_> = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.syntax_kind().as_str() == "objective_c.selector.definition_part"
                    && fact.parent() == definition.parent()
            })
            .collect();
        assert_eq!(
            rootlight_adapter_sdk::canonical_objective_c_selector(definition, &parts, source, 1024)
                .as_deref(),
            Some("value"),
            "{definition:?}; {parts:?}"
        );
    }
    let result = output(source);
    let methods: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.language == "objective-c" && entity.kind == EntityKind::Method)
        .collect();
    assert_eq!(
        methods.len(),
        2,
        "gaps: {:?}; {signatures:?}",
        result
            .document()
            .skipped_regions
            .iter()
            .map(|gap| &gap.detail)
            .collect::<Vec<_>>()
    );
    assert_ne!(methods[0].id, methods[1].id);
}

#[test]
fn markdown_data_examples_keep_addresses_and_alias_bindings_local() {
    let source = concat!(
        "~~~yaml\nname: &entry first\ncopy: *entry\n~~~\n\n",
        "~~~yaml\nname: &entry second\ncopy: *entry\n~~~\n\n",
        "~~~yaml\ncopy: *entry\n~~~\n\n",
        "~~~toml\n[config]\nname = 'first'\n~~~\n\n",
        "~~~toml\n[config]\nname = 'second'\n~~~\n",
    );
    let result = output(source);
    let document = result.document();
    let aliases: Vec<_> = document
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.syntax_kind == "yaml.alias.reference")
        .collect();
    assert_eq!(aliases.len(), 3);
    let mut targets = BTreeSet::new();
    for alias in aliases {
        let start = usize::try_from(alias.source.span().start_byte()).unwrap();
        let fence_start = source[..start].rfind("~~~yaml").unwrap();
        if fence_start == source.rfind("~~~yaml").unwrap() {
            assert!(matches!(alias.target, OccurrenceTarget::Unresolved { .. }));
            assert!(document.skipped_regions.iter().any(|gap| {
                gap.detail == "yaml-alias-target-unavailable"
                    && gap.source.span() == alias.source.span()
            }));
            continue;
        }
        let OccurrenceTarget::Resolved { symbol } = alias.target else {
            panic!("declared alias must bind within its code example");
        };
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        let span = entity.evidence.source.as_ref().unwrap().span();
        assert!(span.start_byte() >= u64::try_from(fence_start).unwrap());
        assert!(span.end_byte() < alias.source.span().start_byte());
        targets.insert(symbol);
    }
    assert_eq!(targets.len(), 2);
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.detail == "yaml-duplicate-mapping-key" || gap.detail.contains("toml-duplicate")
    }));
    let properties: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| entity.language == "toml" && entity.kind == EntityKind::Property)
        .collect();
    assert_eq!(properties.len(), 2);
    assert_ne!(properties[0].id, properties[1].id);
    assert_eq!(properties[0].canonical_name, properties[1].canonical_name);
    let edited = output(&source.replace("first", "a longer replacement value"));
    let data_identities = |result: &AnalysisOutput| {
        result
            .document()
            .entities
            .iter()
            .filter(|entity| matches!(entity.language.as_str(), "yaml" | "toml"))
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(data_identities(&result), data_identities(&edited));
}

#[test]
fn markdown_yaml_clean_fence_keeps_alias_key_identity_beside_recovery() {
    let healthy = "~~~yaml\nbase: &key label\n*key : value\n~~~\n";
    let broken = "~~~yaml\nbroken: [\n~~~\n";
    for source in [
        format!("{healthy}\n{broken}"),
        format!("{broken}\n{healthy}"),
    ] {
        let result = output(&source);
        assert_eq!(result.report().coverage().status(), CoverageStatus::Unknown);
        let document = result.document();
        let property = document
            .entities
            .iter()
            .find(|entity| {
                entity.language == "yaml"
                    && entity.kind == EntityKind::Property
                    && entity.canonical_name == "str:\"label\""
            })
            .expect("a certified clean fence retains its alias-key identity");
        let definition = document
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.role == OccurrenceRole::Definition
                    && occurrence.target
                        == (OccurrenceTarget::Resolved {
                            symbol: property.id,
                        })
            })
            .unwrap();
        let span = definition.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some("*key")
        );
        assert!(document.occurrences.iter().any(|occurrence| {
            occurrence.syntax_kind == "yaml.alias.reference"
                && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
        }));
        assert!(document.skipped_regions.iter().any(|gap| {
            gap.detail == "markdown-code-parse-unavailable"
                && gap.reason == SkippedRegionReason::ParseError
        }));
    }
}

#[test]
fn markdown_yaml_clean_fence_does_not_resolve_aliases_after_native_extraction_clipping() {
    let source = format!(
        "~~~yaml\nbase: &entry value\ncopy: *entry\n*entry : alias-key-value\npadding:\n{}~~~\n\n~~~yaml\nbroken: [\n~~~\n",
        "  - \"optional text\"\n".repeat(100)
    );
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, MARKDOWN);
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let full_budget = limits();
    let full_request = request(&fixture.snapshot, &fixture.source, MARKDOWN, &full_budget);
    let demand = provider
        .required_syntax_fact_count(&full_request.to_parse_request(), &deadline())
        .unwrap();
    let full_parse = rootlight_adapter_sdk::execute_parse(
        provider.as_ref(),
        &full_request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let scalar_count = |parsed: &rootlight_adapter_sdk::ParseOutput| {
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() == "yaml.string.string")
            .count()
    };
    assert_eq!(scalar_count(&full_parse), 100);
    let full = analyze(&analyzer, &full_request, &ExtensionSupport::default());
    assert!(full.document().occurrences.iter().any(|occurrence| {
        occurrence.syntax_kind == "yaml.alias.reference"
            && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    }));
    assert!(full.document().entities.iter().any(|entity| {
        entity.language == "yaml"
            && entity.kind == EntityKind::Property
            && entity.canonical_name == "str:\"value\""
    }));
    // References outrank strings, so both probe aliases survive while the bounded
    // partition drops nonredundant optional scalar evidence from the same fence.
    let budget = limits_with_syntax_records(demand + 32);
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let parsed = rootlight_adapter_sdk::execute_parse(
        provider.as_ref(),
        &initial.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert!(parsed.facts().iter().any(|fact| {
        fact.syntax_kind().as_str() == "markdown.code_parsed.signature"
            && fact.span().start_byte() == 0
    }));
    assert!(
        parsed
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code().as_str() == "syntax-extraction-limit")
    );
    assert!(scalar_count(&parsed) < scalar_count(&full_parse));
    let (clipped, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        clipped.report().coverage().status(),
        CoverageStatus::Unknown
    );
    let aliases: Vec<_> = clipped
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.syntax_kind == "yaml.alias.reference")
        .collect();
    assert_eq!(aliases.len(), 2, "both probe aliases must survive clipping");
    for alias in aliases {
        assert!(matches!(alias.target, OccurrenceTarget::Unresolved { .. }));
        assert!(clipped.document().skipped_regions.iter().any(|gap| {
            gap.detail == "yaml-alias-target-unavailable" && gap.source == alias.source
        }));
        assert!(!clipped.document().relations.iter().any(|relation| {
            relation.subject == RelationEndpoint::Occurrence(alias.id)
                && relation.predicate == RelationPredicate::RefersTo
        }));
    }
    assert!(!clipped.document().entities.iter().any(|entity| {
        entity.language == "yaml"
            && entity.kind == EntityKind::Property
            && entity.canonical_name == "str:\"value\""
    }));
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        demand
    );
    let changed = fixture.next_generation();
    let next = request(&changed.snapshot, &changed.source, MARKDOWN, &budget);
    let replay = analyzer
        .analyze_from_artifact(
            &next,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let fresh = analyze(&analyzer, &next, &ExtensionSupport::default());
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    assert!(replay.document().occurrences.iter().all(|occurrence| {
        occurrence.source.generation() == changed.source.generation()
            && occurrence.source.content_hash() == changed.source.content_hash()
    }));
}

#[test]
fn markdown_malformed_yaml_fences_keep_source_owners_and_healthy_neighbors() {
    assert_malformed_data_fence_ownership(
        "yaml",
        "entry: [1,\n",
        "name: &entry usable\ncopy: *entry\n",
        "copy: *entry\n",
        false,
    );
}

#[test]
fn markdown_malformed_yaml_after_healthy_fence_keeps_its_own_source_owner() {
    assert_malformed_data_fence_ownership(
        "yaml",
        "entry: [1,\n",
        "name: &entry usable\ncopy: *entry\n",
        "copy: *entry\n",
        true,
    );
}

#[test]
fn markdown_malformed_toml_fences_keep_source_owners_and_healthy_neighbors() {
    assert_malformed_data_fence_ownership(
        "toml",
        "entry = [1,\n",
        "[config]\nname = 'usable'\n",
        "[config]\nname = 'neighbor'\n",
        false,
    );
}

fn assert_malformed_data_fence_ownership(
    language: &str,
    broken_body: &str,
    healthy_body: &str,
    neighbor_body: &str,
    healthy_first: bool,
) {
    let (bodies, broken_index, healthy_index) = if healthy_first {
        ([healthy_body, broken_body, neighbor_body], 1, 0)
    } else {
        ([broken_body, healthy_body, neighbor_body], 0, 1)
    };
    let fences = bodies.map(|body| format!("~~~{language}\n{body}~~~\n"));
    let mut offset = 0_u64;
    let ranges = fences.each_ref().map(|fence| {
        let start = offset;
        let end = start + u64::try_from(fence.len()).unwrap();
        offset = end + 1;
        (start, end)
    });
    let (broken_start, broken_end) = ranges[broken_index];
    let (healthy_start, healthy_end) = ranges[healthy_index];
    let source = fences.join("\n");
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, MARKDOWN);
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let demand = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .expect("recoverable data fences preserve identity preflight");
    let parsed = rootlight_adapter_sdk::execute_parse(
        provider.as_ref(),
        &initial.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("recoverable data fences commit source-bound syntax");
    let (result, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("a malformed native data root must not orphan its fence");
    validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(parsed.report().coverage().status(), CoverageStatus::Unknown);
    assert_eq!(result.report().coverage().status(), CoverageStatus::Unknown);
    assert_eq!(artifact.syntax_fact_count(), parsed.facts().len());
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        demand
    );
    assert!(parsed.facts().iter().any(|fact| {
        fact.syntax_kind().as_str() == "markdown.code_error.signature"
            && fact.span().start_byte() == broken_start
            && fact.span().end_byte() == broken_end
    }));
    assert!(result.document().skipped_regions.iter().any(|gap| {
        gap.detail == "markdown-code-parse-unavailable"
            && gap.reason == SkippedRegionReason::ParseError
            && gap.source.span().start_byte() == broken_start
            && gap.source.span().end_byte() == broken_end
    }));

    let document = result.document();
    let mut owners = BTreeSet::new();
    let header_length = u64::try_from(format!("~~~{language}\n").len()).unwrap();
    for (index, (start, end)) in ranges.iter().copied().enumerate() {
        let inside = |span: SourceSpan| start <= span.start_byte() && span.end_byte() <= end;
        let modules: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.language == language
                    && entity.kind == EntityKind::Module
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|site| inside(site.span()))
            })
            .collect();
        assert_eq!(
            modules.len(),
            1,
            "each data fence has one source-owning file module"
        );
        let owner = modules[0];
        let owner_source = owner.evidence.source.as_ref().unwrap();
        assert_eq!(owner_source.span().start_byte(), start + header_length);
        assert_eq!(
            owner_source.span().end_byte(),
            start + header_length + u64::try_from(bodies[index].len()).unwrap()
        );
        assert_eq!(owner_source.content_hash(), fixture.source.content_hash());
        assert_eq!(owner_source.generation(), fixture.source.generation());
        assert!(!document.occurrences.iter().any(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: owner.id })
        }));
        owners.insert(owner.id);
        for entity in document.entities.iter().filter(|entity| {
            entity.language == language
                && entity.kind != EntityKind::Module
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|site| inside(site.span()))
        }) {
            let site = entity.evidence.source.as_ref().unwrap();
            assert_eq!(site.content_hash(), fixture.source.content_hash());
            assert_eq!(site.generation(), fixture.source.generation());
            let mut current = entity;
            for _ in 0..document.entities.len() {
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = current.container else {
                    panic!("embedded data must retain its source-owning module");
                };
                current = document
                    .entities
                    .iter()
                    .find(|item| item.id == parent)
                    .unwrap();
                assert!(inside(current.evidence.source.as_ref().unwrap().span()));
                if current.kind == EntityKind::Module {
                    break;
                }
            }
            assert_eq!(current.id, owner.id, "data ownership must not cross fences");
        }
    }
    assert_eq!(owners.len(), fences.len());
    for (start, end) in [ranges[healthy_index], ranges[2]] {
        assert!(document.entities.iter().any(|entity| {
            entity.language == language
                && entity.kind == EntityKind::Property
                && entity.evidence.source.as_ref().is_some_and(|site| {
                    start <= site.span().start_byte() && site.span().end_byte() <= end
                })
        }));
    }
    if language == "yaml" {
        let aliases: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| site.syntax_kind == "yaml.alias.reference")
            .collect();
        assert_eq!(aliases.len(), 2);
        let neighbor_start = ranges[2].0;
        for alias in aliases {
            if alias.source.span().start_byte() >= neighbor_start {
                assert!(matches!(alias.target, OccurrenceTarget::Unresolved { .. }));
            } else {
                let OccurrenceTarget::Resolved { symbol } = alias.target else {
                    panic!("a healthy fence resolves its own anchor");
                };
                let target = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                let span = target.evidence.source.as_ref().unwrap().span();
                assert!(healthy_start <= span.start_byte() && span.end_byte() <= healthy_end);
            }
        }
    }

    let changed = fixture.next_generation();
    let next = request(&changed.snapshot, &changed.source, MARKDOWN, &budget);
    let replay = analyzer
        .analyze_from_artifact(
            &next,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let (fresh, _) = analyzer
        .analyze_and_capture(
            &next,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    let edited = fixture.rewrite(source.replace("usable", "a longer usable value").as_bytes());
    let edited_result = analyze(
        &analyzer,
        &request(&edited.snapshot, &edited.source, MARKDOWN, &budget),
        &ExtensionSupport::default(),
    );
    let data_ids = |result: &AnalysisOutput| {
        result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.language == language)
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(data_ids(&result), data_ids(&edited_result));
}

#[test]
fn markdown_shader_file_roots_keep_independent_fence_source_owners() {
    let cases = [
        LanguageCase {
            name: "glsl",
            path: "src/example.glsl",
            frontend: "tree-sitter-glsl-0.2.0",
            source: "float Scale() { return 1.0; }\n",
            ..MARKDOWN
        },
        LanguageCase {
            name: "hlsl",
            path: "src/example.hlsl",
            frontend: "tree-sitter-hlsl-0.2.0",
            source: "float Scale() { return 1.0; }\n",
            ..MARKDOWN
        },
        LanguageCase {
            name: "wgsl",
            path: "src/example.wgsl",
            frontend: "tree-sitter-wgsl-0.0.9",
            source: "fn Scale() -> f32 { return 1.0; }\n",
            ..MARKDOWN
        },
    ];
    let provider = Arc::new(provider());
    let budget = limits();
    for ending in ["\n", "\r\n"] {
        let mut source = format!("# Shader examples λ😀{ending}{ending}Prelude.{ending}{ending}");
        let mut bodies = Vec::new();
        for _ in 0..2 {
            for case in cases {
                source.push_str(&format!("~~~{}{ending}", case.name));
                let start = source.len();
                source.push_str(&case.source.replace('\n', ending));
                bodies.push((case, start..source.len()));
                source.push_str(&format!("~~~{ending}{ending}Neighbor λ😀.{ending}{ending}"));
            }
        }
        source.push_str(&format!("Tail λ😀.{ending}"));
        let fixture = Fixture::new(MARKDOWN, source.as_bytes());
        let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
        let parsed = rootlight_adapter_sdk::execute_parse(
            provider.as_ref(),
            &initial.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("shader file roots belong to their included fence body");
        let result = analyze(
            &analyzer(&provider, MARKDOWN),
            &initial,
            &ExtensionSupport::default(),
        );
        validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        let document = result.document();
        let mut identities = BTreeSet::new();
        for (case, body) in &bodies {
            let start = u64::try_from(body.start).unwrap();
            let end = u64::try_from(body.end).unwrap();
            let local = |span: SourceSpan| start <= span.start_byte() && span.end_byte() <= end;
            let prefix = format!("{}.", case.name);
            for fact in parsed
                .facts()
                .iter()
                .filter(|fact| fact.syntax_kind().as_str().starts_with(&prefix))
            {
                assert!(bodies.iter().any(|(owner, range)| {
                    owner.name == case.name
                        && fact.span().start_byte() >= u64::try_from(range.start).unwrap()
                        && fact.span().end_byte() <= u64::try_from(range.end).unwrap()
                }));
                assert_eq!(fact.span().file(), fixture.source.span().file());
            }
            for syntax in [
                format!("{}.file.module", case.name),
                format!("{}.file.scope", case.name),
            ] {
                let roots: Vec<_> = parsed
                    .facts()
                    .iter()
                    .filter(|fact| fact.syntax_kind().as_str() == syntax && local(fact.span()))
                    .collect();
                assert_eq!(roots.len(), 1, "{}: {syntax}", case.name);
                assert_eq!(roots[0].span().start_byte(), start);
                assert_eq!(roots[0].span().end_byte(), end);
            }
            if case.name == "wgsl" {
                let availability: Vec<_> = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.syntax_kind().as_str() == "wgsl.source_availability.expression"
                            && local(fact.span())
                    })
                    .collect();
                assert_eq!(availability.len(), 1);
                assert_eq!(availability[0].span().start_byte(), start);
                assert_eq!(availability[0].span().end_byte(), end);
            }
            let functions: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == case.name
                        && entity.kind == EntityKind::Function
                        && entity.canonical_name == "Scale"
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|site| local(site.span()))
                })
                .collect();
            assert_eq!(functions.len(), 1, "{}", case.name);
            let function = functions[0];
            assert!(
                identities.insert(function.id),
                "same-name fences need distinct owners"
            );
            let owner_source = function.evidence.source.as_ref().unwrap();
            let owner_text = case.source.trim_end_matches('\n');
            assert_eq!(owner_source.span().start_byte(), start);
            assert_eq!(
                owner_source.span().end_byte(),
                start + u64::try_from(owner_text.len()).unwrap()
            );
            assert_eq!(owner_source.content_hash(), fixture.source.content_hash());
            assert_eq!(owner_source.generation(), fixture.source.generation());
            assert_eq!(owner_source.repository(), fixture.source.repository());
            assert_eq!(owner_source.span().file(), fixture.source.span().file());
            assert_eq!(
                source
                    .get(body.start..body.start + owner_text.len())
                    .unwrap(),
                owner_text
            );
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && local(site.source.span()))
                .collect();
            assert_eq!(definitions.len(), 1);
            let definition = definitions[0];
            assert_eq!(
                definition.target,
                OccurrenceTarget::Resolved {
                    symbol: function.id
                }
            );
            let name_start = start + u64::try_from(owner_text.find("Scale").unwrap()).unwrap();
            assert_eq!(definition.source.span().start_byte(), name_start);
            assert_eq!(definition.source.span().end_byte(), name_start + 5);
            assert_eq!(definition.syntactic_text_hash, content_hash(b"Scale"));
            assert_eq!(
                definition.source.content_hash(),
                fixture.source.content_hash()
            );
            assert_eq!(definition.source.generation(), fixture.source.generation());
            assert_eq!(definition.source.repository(), fixture.source.repository());
            assert_eq!(
                definition.source.span().file(),
                fixture.source.span().file()
            );
            assert_eq!(
                definition.id,
                rootlight_ir::derive_occurrence_record_id(definition).unwrap()
            );

            let standalone_source = case.source.replace('\n', ending);
            let standalone = Fixture::new(*case, standalone_source.as_bytes());
            let standalone_result = analyze(
                &analyzer(&provider, *case),
                &request(&standalone.snapshot, &standalone.source, *case, &budget),
                &ExtensionSupport::default(),
            );
            let standalone_function = standalone_result
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function && entity.canonical_name == "Scale"
                })
                .unwrap();
            assert_eq!(function.kind, standalone_function.kind);
            assert_eq!(function.language, standalone_function.language);
            assert_eq!(function.canonical_name, standalone_function.canonical_name);
            let signatures = |result: &AnalysisOutput, symbol| {
                result
                    .document()
                    .extensions
                    .iter()
                    .filter_map(|envelope| {
                        if envelope.namespace != rootlight_ir::LEXICAL_EXTENSION_NAMESPACE {
                            return None;
                        }
                        let evidence =
                            rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                        (evidence.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                            && evidence.subject() == rootlight_ir::FactRef::Entity(symbol))
                        .then(|| evidence.text().to_owned())
                    })
                    .collect::<Vec<_>>()
            };
            let embedded_signatures = signatures(&result, function.id);
            assert!(!embedded_signatures.is_empty());
            assert_eq!(
                embedded_signatures,
                signatures(&standalone_result, standalone_function.id)
            );
        }
        assert_eq!(identities.len(), bodies.len());
    }
}

#[test]
fn markdown_python_transcript_projects_prompt_code_and_excludes_output() {
    let lf = "# Console\n\n~~~python\n>>> import sample.remote as alias\n>>> alpha, beta = emit(\n...     load())\nprinted_only()\n>>> flush()\n~~~\n\n~~~python\ndef adjacent():\n    value = '>>> example()'\n    return value\n~~~\n";
    for source in [lf.to_owned(), lf.replace('\n', "\r\n")] {
        let result = output(&source);
        let document = result.document();
        let written_text = |span: SourceSpan| {
            let start = usize::try_from(span.start_byte()).unwrap();
            let end = usize::try_from(span.end_byte()).unwrap();
            &source[start..end]
        };
        let first = source.find(">>> import").unwrap() as u64;
        let last = (source.find(">>> flush()").unwrap() + ">>> flush()".len()) as u64;
        assert!(document.skipped_regions.iter().all(|region| {
            let span = region.source.span();
            region.detail != "markdown-code-parse-unavailable"
                || span.start_byte() >= last
                || span.end_byte() <= first
        }));
        let project_calls: Vec<_> = document
            .occurrences
            .iter()
            .filter(|row| row.role == OccurrenceRole::CallSite)
            .map(|row| written_text(row.source.span()))
            .collect();
        for name in ["emit", "load", "flush"] {
            assert_eq!(
                project_calls.iter().filter(|&&call| call == name).count(),
                1
            );
        }
        assert_eq!(project_calls.len(), 3);
        for (role, expected) in [
            (OccurrenceRole::Write, "alpha"),
            (OccurrenceRole::Write, "beta"),
            (OccurrenceRole::ImportUse, "import sample.remote as alias"),
        ] {
            let start = source.find(expected).unwrap() as u64;
            let end = start + expected.len() as u64;
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|row| row.role == role
                        && row.source.span().start_byte() == start
                        && row.source.span().end_byte() == end)
                    .count(),
                1
            );
        }
        assert!(
            document
                .occurrences
                .iter()
                .filter(|row| row.role == OccurrenceRole::Read)
                .all(|row| {
                    !matches!(
                        written_text(row.source.span()),
                        "alpha" | "beta" | "sample" | "remote"
                    )
                })
        );
        assert!(document.entities.iter().any(|entity| {
            entity.language == "python"
                && entity.canonical_name == "adjacent"
                && entity.kind == EntityKind::Function
        }));
    }
}

#[test]
fn markdown_python_fenced_formals_and_doctests_keep_each_written_owner() {
    let first = "def sample(value):\n    \"\"\"First example.\n\n    >>> sample(2)\n    3\n    \"\"\"\n    return value + 1\n";
    let second = "def sample(value):\n    \"\"\"Second example.\n\n    >>> sample(3)\n    6\n    \"\"\"\n    return value * 2\n";
    let source = format!("# Examples\n\n~~~python\n{first}~~~\n\n~~~python\n{second}~~~\n");
    let result = output(&source);
    let doc = result.document();
    let mut resolved = Vec::new();
    for (body, expression) in [(first, "sample(2)"), (second, "sample(3)")] {
        let frame = source.find(body).unwrap();
        let at = |offset: usize, len: usize, role| {
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| {
                    let span = site.source.span();
                    site.role == role
                        && span.start_byte() == (frame + offset) as u64
                        && span.end_byte() == (frame + offset + len) as u64
                })
                .collect::<Vec<_>>();
            let [exact] = sites.as_slice() else {
                panic!("expected one {role:?} at {offset}")
            };
            *exact
        };
        let definition = at("def ".len(), "sample".len(), OccurrenceRole::Definition);
        let parameter = at(
            "def sample(".len(),
            "value".len(),
            OccurrenceRole::Definition,
        );
        let OccurrenceTarget::Resolved { symbol: function } = definition.target else {
            panic!("expected a written sample function")
        };
        let OccurrenceTarget::Resolved { symbol: formal } = parameter.target else {
            panic!("expected a written formal parameter")
        };
        resolved.push((function, formal));
        for (role, predicate, target, offset, length) in [
            (
                OccurrenceRole::Read,
                RelationPredicate::Reads,
                formal,
                body.find("return value").unwrap() + "return ".len(),
                "value".len(),
            ),
            (
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                formal,
                body.find("return value").unwrap() + "return ".len(),
                "value".len(),
            ),
            (
                OccurrenceRole::CallSite,
                RelationPredicate::Calls,
                function,
                body.find(expression).unwrap(),
                "sample".len(),
            ),
        ] {
            let site = at(offset, length, role);
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: target },
                "{role:?} at {offset} with native label {} and owner {:?}",
                site.syntax_kind,
                site.enclosing,
            );
            if role == OccurrenceRole::CallSite {
                let namespace = doc
                    .entities
                    .iter()
                    .find(|entity| Some(entity.id) == site.enclosing)
                    .unwrap();
                assert_eq!(namespace.canonical_name, "<doctest>");
                assert_eq!(namespace.kind, EntityKind::Namespace);
                assert_eq!(
                    namespace.container,
                    Some(rootlight_ir::ContainerRef::Entity(function))
                );
            } else {
                assert_eq!(site.enclosing, Some(function));
            }
            assert_eq!(
                doc.relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == predicate
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(target)
                            && edge.evidence.source.as_ref() == Some(&site.source)
                    })
                    .count(),
                1
            );
        }
    }
    assert_ne!(resolved[0].0, resolved[1].0);
    assert_ne!(resolved[0].1, resolved[1].1);
}

#[test]
fn markdown_python_transcript_bindings_stay_inside_the_written_fence() {
    let lf = "# Console\n\n~~~python\n>>> import example as connector\n>>> left, right = connector.pair()\n>>> show(left, right)\nprinted_only = left\n~~~\n\n~~~python\n>>> show(left)\n>>> left = 5\n>>> show(left, printed_only)\n~~~\n";
    for source in [lf.to_owned(), lf.replace('\n', "\r\n")] {
        let result = output(&source);
        let document = result.document();
        let at = |needle: &str, name: &str, role| {
            let start = (source.find(needle).unwrap() + needle.find(name).unwrap()) as u64;
            let found = document
                .occurrences
                .iter()
                .filter(|site| {
                    let span = site.source.span();
                    site.role == role
                        && span.start_byte() == start
                        && span.end_byte() == start + name.len() as u64
                })
                .collect::<Vec<_>>();
            let [site] = found.as_slice() else {
                panic!("expected one {role:?} for {name} in {needle}")
            };
            *site
        };
        let mut witnessed = Vec::new();
        for (binding, usage, name, writes) in [
            ("as connector", "connector.pair", "connector", false),
            ("left, right =", "show(left, right)", "left", true),
            ("left, right =", "show(left, right)", "right", true),
            ("left = 5", "show(left, printed_only)", "left", true),
        ] {
            let declared = at(binding, name, OccurrenceRole::Definition);
            let OccurrenceTarget::Resolved { symbol } = declared.target else {
                panic!("expected a transcript definition for {name}")
            };
            let entity = document
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(entity.kind, EntityKind::Variable);
            let owner = document
                .entities
                .iter()
                .find(|entity| Some(entity.id) == declared.enclosing)
                .unwrap();
            assert_eq!(owner.kind, EntityKind::Module);
            witnessed.push((symbol, owner.id));
            for (where_written, role, predicate) in [
                (usage, OccurrenceRole::Read, RelationPredicate::Reads),
                (
                    usage,
                    OccurrenceRole::Reference,
                    RelationPredicate::RefersTo,
                ),
                (binding, OccurrenceRole::Write, RelationPredicate::Writes),
            ] {
                if !writes && role == OccurrenceRole::Write {
                    continue;
                }
                let site = at(where_written, name, role);
                assert_eq!(site.enclosing, Some(owner.id));
                assert_eq!(site.target, declared.target);
                assert_eq!(
                    document
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == predicate
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                                && edge.evidence.source.as_ref() == Some(&site.source)
                        })
                        .count(),
                    1
                );
            }
        }
        assert_ne!(witnessed[1].0, witnessed[3].0);
        assert_ne!(witnessed[1].1, witnessed[3].1);
        for (usage, name) in [
            ("show(left)", "left"),
            ("show(left, printed_only)", "printed_only"),
        ] {
            for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
                assert!(matches!(
                    at(usage, name, role).target,
                    OccurrenceTarget::Unresolved { .. }
                ));
            }
        }
    }
}

#[test]
fn markdown_python_plain_fence_binds_assignments_after_the_initializer() {
    let source = "# Example\n\n~~~python\n  amount = amount + 1\n  display(amount)\n~~~\n";
    let result = output(source);
    let document = result.document();
    let positions = source
        .match_indices("amount")
        .map(|(start, _)| start as u64)
        .collect::<Vec<_>>();
    let at = |index: usize, role| {
        let low = positions[index];
        let matches = document
            .occurrences
            .iter()
            .filter(|site| {
                let span = site.source.span();
                site.role == role
                    && span.start_byte() == low
                    && span.end_byte() == low + "amount".len() as u64
            })
            .collect::<Vec<_>>();
        let [site] = matches.as_slice() else {
            panic!("expected one {role:?} at {low}")
        };
        *site
    };
    let declaration = at(0, OccurrenceRole::Definition);
    let OccurrenceTarget::Resolved { symbol } = declaration.target else {
        panic!("expected a lexical declaration for the written assignment")
    };
    let write = at(0, OccurrenceRole::Write);
    assert_eq!(write.target, declaration.target);
    assert_eq!(
        at(1, OccurrenceRole::Reference).syntax_kind,
        "python.module_binding_unavailable.reference"
    );
    for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
        assert!(matches!(
            at(1, role).target,
            OccurrenceTarget::Unresolved { .. }
        ));
        let site = at(2, role);
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
        assert_eq!(site.enclosing, write.enclosing);
    }
}

#[test]
fn markdown_fenced_examples_keep_distinct_owners_and_original_coordinates() {
    let source = "# Examples\r\n\r\n> ~~~rust\r\n> fn greet() {}\r\n> ~~~\r\n\r\n~~~rust\r\nfn greet() {}\r\n~~~\r\n";
    let result = output(source);
    let functions: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "greet")
        .collect();
    assert_eq!(functions.len(), 2);
    assert_ne!(functions[0].id, functions[1].id);
    let mut owners = BTreeSet::new();
    for entity in functions {
        assert_eq!(entity.language, "rust");
        let source_ref = entity.evidence.source.as_ref().unwrap();
        assert_eq!(source_ref.content_hash(), content_hash(source.as_bytes()));
        let span = source_ref.span();
        assert_eq!(
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            "fn greet() {}"
        );
        let relation = result
            .document()
            .relations
            .iter()
            .find(|relation| {
                relation.predicate == RelationPredicate::Contains
                    && relation.object == rootlight_ir::RelationEndpoint::Entity(entity.id)
            })
            .unwrap();
        owners.insert(relation.subject);
    }
    assert_eq!(owners.len(), 2);
}

#[test]
fn markdown_object_methods_keep_their_written_object_and_parameter_owners() {
    const METHOD: &str = "test(node, directiveMeta) { return 0 }";
    const OBJECT: &str = "{ test(node, directiveMeta) { return 0 } }";
    let source = format!(
        "# Examples λ\r\n\r\n\
         \x60\x60\x60js\r\n\
         compiler.compile({{ directives: {OBJECT} }});\r\n\
         \x60\x60\x60\r\n\r\n\
         \x60\x60\x60js\r\n\
         class Example {{ test() {{}} }}\r\n\
         compiler.compile({{ directives: {OBJECT} }});\r\n\
         \x60\x60\x60\r\n",
    );
    let result = output(&source);
    let document = result.document();
    let range = |start, len| {
        (
            u64::try_from(start).unwrap(),
            u64::try_from(start + len).unwrap(),
        )
    };
    let entity_at = |kind, bytes| {
        let entities = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == kind
                    && entity.language == "javascript"
                    && entity.evidence.source.as_ref().is_some_and(|evidence| {
                        let span = evidence.span();
                        (span.start_byte(), span.end_byte()) == bytes
                    })
            })
            .collect::<Vec<_>>();
        let [entity] = entities.as_slice() else {
            panic!("one written {kind:?} at {bytes:?}");
        };
        *entity
    };
    let owned_definition = |entity: &rootlight_ir::EntityRecord, owner, bytes| {
        assert_eq!(
            entity.container,
            Some(rootlight_ir::ContainerRef::Entity(owner))
        );
        let contains = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.object == RelationEndpoint::Entity(entity.id)
            })
            .map(|edge| edge.subject)
            .collect::<Vec<_>>();
        assert_eq!(contains, [RelationEndpoint::Entity(owner)]);
        let definitions = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
            })
            .collect::<Vec<_>>();
        let [definition] = definitions.as_slice() else {
            panic!("one written definition and owner");
        };
        let span = definition.source.span();
        assert_eq!((span.start_byte(), span.end_byte()), bytes);
        assert_eq!(definition.enclosing, Some(owner));
        assert_eq!(
            definition.source.content_hash(),
            content_hash(source.as_bytes())
        );
        assert_eq!(definition.evidence.source, entity.evidence.source);
    };

    let mut guest_modules = BTreeSet::new();
    let mut methods = BTreeSet::new();
    for (object_start, _) in source.match_indices(OBJECT) {
        let shape = entity_at(EntityKind::Struct, range(object_start, OBJECT.len()));
        let Some(rootlight_ir::ContainerRef::Entity(guest)) = shape.container else {
            panic!("written object belongs to a guest module");
        };
        assert!(guest_modules.insert(guest));
        let method_start = object_start + OBJECT.find(METHOD).unwrap();
        let method = entity_at(EntityKind::Method, range(method_start, METHOD.len()));
        assert!(methods.insert(method.id));
        owned_definition(method, shape.id, range(method_start, "test".len()));
        for name in ["node", "directiveMeta"] {
            let bytes = range(method_start + METHOD.find(name).unwrap(), name.len());
            let parameter = entity_at(EntityKind::Parameter, bytes);
            owned_definition(parameter, method.id, bytes);
        }
    }
    assert_eq!(guest_modules.len(), 2);
    let class_body = "class Example { test() {} }";
    let class_start = source.find(class_body).unwrap();
    let class = entity_at(EntityKind::Class, range(class_start, class_body.len()));
    let class_method_start = class_start + class_body.find("test() {}").unwrap();
    let class_method = entity_at(
        EntityKind::Method,
        range(class_method_start, "test() {}".len()),
    );
    owned_definition(
        class_method,
        class.id,
        range(class_method_start, "test".len()),
    );
    for (start, name) in source.match_indices("compiler.compile") {
        let bytes = range(start, name.len());
        let calls = document
            .occurrences
            .iter()
            .filter(|site| {
                let span = site.source.span();
                site.role == OccurrenceRole::CallSite
                    && (span.start_byte(), span.end_byte()) == bytes
            })
            .collect::<Vec<_>>();
        let [call] = calls.as_slice() else {
            panic!("one exact external invocation");
        };
        assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
    }
}

#[test]
fn markdown_object_shapes_stay_in_their_written_guest_modules() {
    let source = concat!(
        "# Examples λ\r\n\r\n",
        "```js\r\n",
        "record({ outer: { leaf: first } });\r\n",
        "```\r\n\r\n",
        "```js\r\n",
        "record({ leaf: second });\r\n",
        "```\r\n\r\n",
        "```ts\r\n",
        "record({ leaf: third });\r\n",
        "```\r\n",
    );
    let result = output(source);
    let document = result.document();
    let entity_at = |kind, language: &str, start: usize, length: usize| {
        let start = u64::try_from(start).unwrap();
        let end = start + u64::try_from(length).unwrap();
        let mut matches = document.entities.iter().filter(|entity| {
            entity.kind == kind
                && entity.language == language
                && entity.evidence.source.as_ref().is_some_and(|evidence| {
                    let span = evidence.span();
                    (span.start_byte(), span.end_byte()) == (start, end)
                })
        });
        let entity = matches.next().expect("one exact authored entity");
        assert!(matches.next().is_none());
        entity
    };
    let mut modules = BTreeSet::new();
    for (language, body, objects) in [
        (
            "javascript",
            "record({ outer: { leaf: first } });\r\n",
            &[
                (
                    "{ outer: { leaf: first } }",
                    "outer: { leaf: first }",
                    "outer",
                ),
                ("{ leaf: first }", "leaf: first", "leaf"),
            ][..],
        ),
        (
            "javascript",
            "record({ leaf: second });\r\n",
            &[("{ leaf: second }", "leaf: second", "leaf")][..],
        ),
        (
            "typescript",
            "record({ leaf: third });\r\n",
            &[("{ leaf: third }", "leaf: third", "leaf")][..],
        ),
    ] {
        let body_start = source.find(body).unwrap();
        let module = entity_at(EntityKind::Module, language, body_start, body.len());
        assert!(modules.insert(module.id));
        for &(object, pair, name) in objects {
            let object_start = body_start + body.find(object).unwrap();
            let pair_start = body_start + body.find(pair).unwrap();
            let shape = entity_at(EntityKind::Struct, language, object_start, object.len());
            let field = entity_at(EntityKind::Field, language, pair_start, pair.len());
            assert_eq!(shape.canonical_name, "<object-literal>");
            assert_eq!(field.canonical_name, name);
            for (entity, owner, start, spelling) in [
                (shape, module.id, object_start, object),
                (field, shape.id, pair_start, name),
            ] {
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(owner)),
                    "{spelling} belongs to its authored guest or object"
                );
                let owners: Vec<_> = document
                    .relations
                    .iter()
                    .filter(|relation| {
                        relation.predicate == RelationPredicate::Contains
                            && relation.object == RelationEndpoint::Entity(entity.id)
                    })
                    .map(|relation| relation.subject)
                    .collect();
                assert_eq!(owners, [RelationEndpoint::Entity(owner)]);
                let definitions: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|occurrence| {
                        occurrence.role == OccurrenceRole::Definition
                            && occurrence.target
                                == (OccurrenceTarget::Resolved { symbol: entity.id })
                    })
                    .collect();
                let [definition] = definitions.as_slice() else {
                    panic!("one definition for {spelling}");
                };
                assert_eq!(definition.enclosing, Some(owner));
                let span = definition.source.span();
                assert_eq!(span.start_byte(), u64::try_from(start).unwrap());
                assert_eq!(
                    span.end_byte(),
                    u64::try_from(start + spelling.len()).unwrap()
                );
                assert_eq!(
                    definition.source.content_hash(),
                    content_hash(source.as_bytes())
                );
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(spelling.as_bytes())
                );
            }
        }
    }
}

#[test]
fn markdown_named_links_and_images_bind_the_first_document_definition() {
    let source = "[text][Guide] [GUIDE][] [guide] ![alt][Guide] ![guide][] ![GUIDE]\n\n> [Guide]: first.md\n\n[guide]: second.md\n";
    let result = output(source);
    let target = result
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::LinkDefinition && entity.canonical_name == "[Guide]"
        })
        .unwrap();
    let references: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.role == OccurrenceRole::Reference)
        .collect();
    assert_eq!(references.len(), 6, "{references:#?}");
    for reference in references {
        assert_eq!(
            reference.target,
            OccurrenceTarget::Resolved { symbol: target.id }
        );
        let span = reference.source.span();
        assert_eq!(
            reference.syntactic_text_hash,
            content_hash(
                &source.as_bytes()[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()]
            )
        );
        assert!(result.document().relations.iter().any(|relation| {
            relation.predicate == rootlight_ir::RelationPredicate::RefersTo
                && relation.subject == rootlight_ir::RelationEndpoint::Occurrence(reference.id)
                && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id)
        }));
    }
    assert_eq!(
        result
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::LinkDefinition)
            .count(),
        2
    );
}

#[test]
fn markdown_host_links_survive_native_nushell_child_recovery() {
    let themes = concat!(
        "# Nushell Themes\n\n",
        "```nu\nsource nu-themes/<theme>.nu\n```\n\n",
        "```nu\n> use nu-themes/tokyo-night.nu\n> tokyo-night\n```\n\n",
        "The parent `nu_scripts` package can be installed and updated using [Nupm].\n\n",
        "1. Install [Nupm] by following the [Nupm instructions]\n\n",
        "[Nupm]: https://github.com/nushell/nupm\n",
        "[Nupm instructions]: https://github.com/nushell/nupm#recycle-installation-toc\n",
    );
    for (source, count) in [
        ("[text][Guide] [GUIDE][]\n\n[Guide]: first.md\n\n~~~nu\ndef broken [\n~~~\n\n[guide]: second.md\n".to_owned(), 2),
        (themes.to_owned(), 3),
    ] {
        let provider = Arc::new(provider());
        let fixture = Fixture::new(MARKDOWN, source.as_bytes());
        let bounds = limits();
        let input = request(&fixture.snapshot, &fixture.source, MARKDOWN, &bounds);
        let parsed = rootlight_adapter_sdk::execute_parse(&*provider, &input.to_parse_request(), MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback, &deadline()).unwrap();
        assert_eq!(parsed.report().coverage().status(), CoverageStatus::Unknown, "native child diagnostics: {:?}", parsed.diagnostics());
        let result = analyze(&analyzer(&provider, MARKDOWN), &input, &ExtensionSupport::default());
        assert!(result.document().diagnostics.iter().any(|diagnostic| diagnostic.code == "syntax-error-recovery"));
        assert!(result.document().skipped_regions.iter().any(|gap| gap.detail == "markdown-code-parse-unavailable"));
        let references: Vec<_> = result.document().occurrences.iter().filter(|site| named_markdown_reference(site.syntax_kind.as_str())).collect();
        assert_eq!(references.len(), count);
        for site in references {
            let OccurrenceTarget::Resolved { symbol } = site.target else { panic!("host link lost after foreign recovery: {}", site.syntax_kind) };
            let definition = result.document().entities.iter().find(|entity| entity.id == symbol).unwrap();
            assert_eq!(definition.kind, EntityKind::LinkDefinition);
            assert!(result.document().relations.iter().any(|edge| edge.predicate == RelationPredicate::RefersTo && edge.subject == RelationEndpoint::Occurrence(site.id) && edge.object == RelationEndpoint::Entity(symbol)));
            if source.contains("first.md") { assert_eq!(definition.canonical_name, "[Guide]"); }
        }
    }
}

fn named_markdown_reference(label: &str) -> bool {
    matches!(
        label,
        "markdown.reference_label.reference"
            | "markdown.shortcut_link.reference"
            | "markdown.collapsed_link.reference"
            | "markdown.shortcut_image.reference"
            | "markdown.collapsed_image.reference"
    )
}

#[test]
fn markdown_host_certificate_artifacts_reject_changed_source_file_and_context() {
    let source = "[Guide] [GUIDE][]\n\n[Guide]: first.md\n\n```nu\ndef broken [\n```\n";
    let provider = Arc::new(provider());
    let frontend = analyzer(&provider, MARKDOWN);
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let bounds = limits();
    let input = request(&fixture.snapshot, &fixture.source, MARKDOWN, &bounds);
    let (result, artifact) = frontend
        .analyze_and_capture(
            &input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert!(artifact.syntax_partition_complete());
    let resolved = |result: &AnalysisOutput| {
        result
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                named_markdown_reference(site.syntax_kind.as_str())
                    && matches!(site.target, OccurrenceTarget::Resolved { .. })
            })
            .count()
    };
    assert_eq!(resolved(&result), 2);
    let next = fixture.next_generation();
    let rebound = frontend
        .analyze_from_artifact(
            &request(&next.snapshot, &next.source, MARKDOWN, &bounds),
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(resolved(&rebound), 2);
    assert!(
        rebound
            .document()
            .occurrences
            .iter()
            .all(|site| site.source.generation() == next.source.generation())
    );
    let included = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(MARKDOWN),
        EncodingId::utf8(),
        vec![IncludedRange::new(
            fixture.source.span(),
            language(MARKDOWN),
        )],
        AnalysisTier::TierD,
        build_context(),
        &bounds,
    )
    .unwrap()
    .with_generated_status(false);
    let foreign_case = LanguageCase {
        path: "docs/other.md",
        ..MARKDOWN
    };
    let foreign = Fixture::new(foreign_case, source.as_bytes());
    for input in [
        &included,
        &request(&foreign.snapshot, &foreign.source, foreign_case, &bounds),
    ] {
        assert!(
            matches!(frontend.analyze_from_artifact(input, &artifact, ExtensionSupport::default(), MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback, &deadline()), Err(AdapterError::ProviderFailed { code }) if code.as_str() == "treesitter-structural-artifact-mismatch")
        );
    }
    let changed = fixture.rewrite(source.replacen("[Guide]", "`Guide`", 1).as_bytes());
    assert!(
        matches!(frontend.analyze_from_artifact(&request(&changed.snapshot, &changed.source, MARKDOWN, &bounds), &artifact, ExtensionSupport::default(), MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback, &deadline()), Err(AdapterError::ProviderFailed { code }) if code.as_str() == "treesitter-structural-artifact-mismatch")
    );
}

#[test]
fn markdown_host_marker_cannot_certify_a_later_clipped_capture_partition() {
    let source = format!(
        "{}\n\n[Guide]: first.md\n\n```nu\ndef broken [\n```\n",
        "[Guide] ".repeat(64)
    );
    let provider = Arc::new(provider());
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let bounds = limits_with_syntax_records(32);
    let input = request(&fixture.snapshot, &fixture.source, MARKDOWN, &bounds);
    let parsed = rootlight_adapter_sdk::execute_parse(
        &*provider,
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert!(
        parsed
            .facts()
            .iter()
            .any(|fact| fact.syntax_kind().as_str() == "markdown.host_inline_complete.signature")
    );
    assert!(
        parsed
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code().as_str() == "syntax-extraction-limit")
    );
    let result = analyze(
        &analyzer(&provider, MARKDOWN),
        &input,
        &ExtensionSupport::default(),
    );
    let references: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|site| named_markdown_reference(site.syntax_kind.as_str()))
        .collect();
    assert!(
        !references.is_empty(),
        "a retained reference exercises the certificate consumer"
    );
    assert!(
        references
            .iter()
            .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "markdown-reference-target-unavailable")
    );
}

#[test]
fn markdown_reference_comparison_preserves_unicode_and_container_source() {
    let source = "> [text][Straße\r\n> label] [É] [e\u{301}] [A\u{a0}B] [a b]\r\n\r\n[STRASSE label]: one.md\r\n[é]: two.md\r\n[a b]: three.md\r\n";
    let result = output(source);
    for (written, expected) in [
        ("[Straße\r\n> label]", Some("[STRASSE label]")),
        ("[É]", Some("[é]")),
        ("[e\u{301}]", None),
        ("[A\u{a0}B]", None),
        ("[a b]", Some("[a b]")),
    ] {
        let occurrence = result
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.role == OccurrenceRole::Reference
                    && occurrence.syntactic_text_hash == content_hash(written.as_bytes())
            })
            .unwrap_or_else(|| panic!("missing {written:?}"));
        let target = expected.map(|name| {
            result
                .document()
                .entities
                .iter()
                .find(|entity| entity.canonical_name == name)
                .unwrap()
                .id
        });
        if let Some(symbol) = target {
            assert_eq!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol },
                "{written}"
            );
        } else {
            assert!(
                matches!(occurrence.target, OccurrenceTarget::Unresolved { .. }),
                "{written}"
            );
        }
    }
}

#[test]
fn markdown_bounded_plans_do_not_guess_reference_targets() {
    let source = format!(
        "> paragraph\n{}\n{}\n[ref]: target.md\n",
        "> continued\n".repeat(33),
        "[ref]\n\n".repeat(34)
    );
    let result = output(&source);
    assert_eq!(result.report().coverage().status(), CoverageStatus::Bounded);
    assert!(result.document().skipped_regions.iter().any(|gap| {
        gap.detail == "markdown-inline-budget-unavailable"
            && gap.reason == SkippedRegionReason::ResourceLimit
    }));
    let references: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.role == OccurrenceRole::Reference)
        .collect();
    assert_eq!(references.len(), 34);
    for occurrence in references {
        assert!(matches!(
            occurrence.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(result.document().skipped_regions.iter().any(|gap| {
            gap.detail == "markdown-reference-target-unavailable"
                && gap.source.span() == occurrence.source.span()
        }));
    }
}

#[test]
fn markdown_named_references_after_many_paragraphs_keep_exact_targets() {
    let source = format!("{}\n[ref]: target.md\n", "[ref]\n\n".repeat(257));
    let result = output(&source);
    let definition = result
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::LinkDefinition)
        .unwrap();
    let references: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.syntax_kind == "markdown.shortcut_link.reference")
        .collect();
    assert_eq!(references.len(), 257);
    for occurrence in references {
        assert_eq!(
            occurrence.target,
            OccurrenceTarget::Resolved {
                symbol: definition.id
            }
        );
        assert_eq!(occurrence.syntactic_text_hash, content_hash(b"[ref]"));
    }
    assert!(!result.document().skipped_regions.iter().any(|gap| {
        matches!(
            gap.detail.as_str(),
            "markdown-inline-budget-unavailable" | "markdown-reference-target-unavailable"
        )
    }));
}

#[test]
fn markdown_table_cells_bind_written_references_independently() {
    let source = concat!(
        "# Links\n\n",
        "| [Heading][guide] | Picture | Invalid |\n",
        "| --- | --- | --- |\n",
        "| [Guide][guide] | ![Preview][picture] | `[hidden][guide]` |\n",
        "| [Broken | Split] |   |\n\n",
        "[guide]: guide.md\n",
        "[picture]: pictures/preview.png\n",
    );
    let result = output(source);
    let document = result.document();
    let references = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "markdown.reference_label.reference")
        .collect::<Vec<_>>();
    assert_eq!(references.len(), 3, "{references:?}");
    for (token, context) in [
        ("[guide]", "[Heading][guide]"),
        ("[guide]", "[Guide][guide]"),
        ("[picture]", "![Preview][picture]"),
    ] {
        let begin = source.find(context).unwrap() + context.find(token).unwrap();
        let start = u64::try_from(begin).unwrap();
        let stop = u64::try_from(begin + token.len()).unwrap();
        let matches = references
            .iter()
            .filter(|site| {
                site.source.span().start_byte() == start && site.source.span().end_byte() == stop
            })
            .collect::<Vec<_>>();
        let [site] = matches.as_slice() else {
            panic!("one reference in {context}: {matches:?}")
        };
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("document reference has no target: {site:?}");
        };
        assert!(document.entities.iter().any(|entity| entity.id == symbol
            && entity.kind == EntityKind::LinkDefinition
            && entity.canonical_name == token));
        assert!(
            document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.object == RelationEndpoint::Entity(symbol))
        );
    }
}

#[test]
fn markdown_resolved_reference_artifacts_rebind_without_changing_targets() {
    let source = "> [text][first\n> label]\n\n> [FIRST\n> LABEL]: target.md\n";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, MARKDOWN);
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let changed = fixture.next_generation();
    let next = request(&changed.snapshot, &changed.source, MARKDOWN, &budget);
    let replay = analyzer
        .analyze_from_artifact(
            &next,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let fresh = analyze(&analyzer, &next, &ExtensionSupport::default());
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    let original = first
        .document()
        .occurrences
        .iter()
        .find(|occurrence| occurrence.role == OccurrenceRole::Reference)
        .unwrap();
    assert!(matches!(original.target, OccurrenceTarget::Resolved { .. }));
    let current = replay
        .document()
        .occurrences
        .iter()
        .find(|occurrence| occurrence.role == OccurrenceRole::Reference)
        .unwrap();
    assert_eq!(current.target, original.target);
    assert_eq!(current.source.generation(), changed.source.generation());
    assert_eq!(
        current.syntactic_text_hash,
        content_hash(b"[first\n> label]")
    );
}

#[test]
fn markdown_inline_evidence_preserves_written_spans_and_hashes() {
    let source = "# Links\r\n\r\n> é [full][Guide] [Guide][] [Guide] [direct](guide.md)\r\n> <https://example.test> and `code [opaque](hidden.md)`\r\n\r\n[Guide]: target.md\r\n";
    let result = output(source);
    let actual: BTreeSet<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.role != OccurrenceRole::Definition)
        .map(|occurrence| {
            let span = occurrence.source.span();
            let text = &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()];
            assert_eq!(
                occurrence.syntactic_text_hash,
                content_hash(text.as_bytes())
            );
            assert_eq!(
                occurrence.source.content_hash(),
                content_hash(source.as_bytes())
            );
            (occurrence.syntax_kind.as_str(), text)
        })
        .collect();
    for expected in [
        ("markdown.reference_label.reference", "[Guide]"),
        ("markdown.collapsed_link.reference", "[Guide][]"),
        ("markdown.shortcut_link.reference", "[Guide]"),
        ("markdown.link_destination.reference", "guide.md"),
        (
            "markdown.link_destination.reference",
            "<https://example.test>",
        ),
        ("markdown.code_span.string", "`code [opaque](hidden.md)`"),
    ] {
        assert!(
            actual.contains(&expected),
            "missing {expected:?}: {actual:#?}"
        );
    }
    assert!(
        !actual
            .iter()
            .any(|(kind, text)| kind.ends_with(".reference") && text.contains("hidden.md"))
    );
}

#[test]
fn markdown_inline_delimiters_do_not_cross_paragraphs() {
    let source = "[opening\n\nclosing](hidden.md)\n\n`[literal](also-hidden.md)`\n\n```text\n[opaque](fenced.md)\n```\n";
    let result = output(source);
    assert!(
        result
            .document()
            .occurrences
            .iter()
            .all(|occurrence| { occurrence.syntax_kind != "markdown.link_destination.reference" })
    );
}

#[test]
fn markdown_inline_embedded_syntax_remains_an_exact_scoped_gap() {
    let source = "Written <i title='x'>word</i> and $x+y$.\n";
    let result = output(source);
    let gaps: BTreeSet<_> = result
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "markdown-inline-embedded-unavailable")
        .map(|gap| {
            assert_eq!(gap.domain, FactDomain::Entities);
            let span = gap.source.span();
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()]
        })
        .collect();
    assert_eq!(gaps, BTreeSet::from(["<i title='x'>", "</i>", "$x+y$"]));
}

#[test]
fn markdown_native_paragraphs_do_not_consume_foreign_language_ranges() {
    let source = "[direct](guide.md)\n\n".repeat(257);
    let result = output(&source);
    assert_eq!(
        result
            .document()
            .occurrences
            .iter()
            .filter(|occurrence| {
                occurrence.syntax_kind == "markdown.link_destination.reference"
            })
            .count(),
        257
    );
    let gaps: Vec<_> = result
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "markdown-inline-budget-unavailable")
        .collect();
    assert!(gaps.is_empty());
    assert_eq!(
        result.report().coverage().status(),
        output("[direct](guide.md)\n\n")
            .report()
            .coverage()
            .status()
    );
}

#[test]
fn markdown_many_quoted_paragraphs_keep_exact_unicode_source_ranges() {
    let source = "> é [direct](guide.md)\r\n> continued 🚀\r\n\r\n".repeat(257);
    let result = output(&source);
    let references: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.syntax_kind == "markdown.link_destination.reference")
        .collect();
    assert_eq!(references.len(), 257);
    for reference in references {
        let span = reference.source.span();
        assert_eq!(
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            "guide.md"
        );
        assert_eq!(
            reference.source.content_hash(),
            content_hash(source.as_bytes())
        );
        assert_eq!(reference.syntactic_text_hash, content_hash(b"guide.md"));
    }
    assert!(
        !result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "markdown-inline-budget-unavailable")
    );
}

#[test]
fn markdown_single_block_fragment_limit_keeps_other_paragraphs_available() {
    let source = format!(
        "> [blocked](blocked.md)\n{}\n[healthy](healthy.md)\n",
        "> continued\n".repeat(33)
    );
    let result = output(&source);
    let references: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.syntax_kind == "markdown.link_destination.reference")
        .collect();
    assert_eq!(references.len(), 1);
    assert_eq!(
        references[0].syntactic_text_hash,
        content_hash(b"healthy.md")
    );
    let gaps: Vec<_> = result
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "markdown-inline-budget-unavailable")
        .collect();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, SkippedRegionReason::ResourceLimit);
    assert!(
        gaps[0].source.span().end_byte()
            < u64::try_from(source.find("[healthy]").unwrap()).unwrap()
    );
}

#[test]
fn markdown_blocks_preserve_authored_names_and_kinds() {
    let result = output(MARKDOWN.source);
    let document = result.document();
    let names: BTreeSet<_> = document
        .entities
        .iter()
        .map(|entity| (entity.kind, entity.canonical_name.as_str()))
        .collect();
    assert_eq!(
        names,
        BTreeSet::from([
            (EntityKind::Module, MARKDOWN.path),
            (EntityKind::DocumentSection, "Storage *rules*"),
            (EntityKind::DocumentSection, "Shared cache"),
            (EntityKind::DocumentSection, "Other section"),
            (EntityKind::LinkDefinition, "[Guide]"),
        ])
    );
    assert!(
        document
            .entities
            .iter()
            .all(|entity| entity.language == "markdown")
    );
    assert_eq!(document.version, rootlight_ir::NormalizedIrVersion::V1_5);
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
        let text = &MARKDOWN.source[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        assert_eq!(text, entity.canonical_name);
        assert_eq!(
            definitions[0].syntactic_text_hash,
            content_hash(text.as_bytes())
        );
        assert_eq!(
            definitions[0].source.content_hash(),
            content_hash(MARKDOWN.source.as_bytes())
        );
    }
}

#[test]
fn markdown_section_ownership_follows_written_levels_including_setext() {
    let result = output(MARKDOWN.source);
    let document = result.document();
    for (name, owner, exact_text) in [
        (
            "Storage *rules*",
            MARKDOWN.path,
            MARKDOWN.source.split("Other section").next().unwrap(),
        ),
        (
            "Shared cache",
            "Storage *rules*",
            "## Shared cache\r\n\r\n[Guide]: <guide.md> \"Help\"\r\n\r\nBody.\r\n\r\n",
        ),
        (
            "[Guide]",
            "Shared cache",
            "[Guide]: <guide.md> \"Help\"\r\n",
        ),
        (
            "Other section",
            MARKDOWN.path,
            "Other section\r\n=============\r\nTail.\r\n",
        ),
    ] {
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.canonical_name == name)
            .unwrap();
        let parent = document
            .entities
            .iter()
            .find(|entity| entity.canonical_name == owner)
            .unwrap();
        assert!(
            document
                .relations
                .iter()
                .any(|relation| relation.predicate == RelationPredicate::Contains
                    && relation.subject == RelationEndpoint::Entity(parent.id)
                    && relation.object == RelationEndpoint::Entity(entity.id)),
            "{name} -> {owner}"
        );
        let span = entity.evidence.source.as_ref().unwrap().span();
        assert_eq!(
            &MARKDOWN.source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            exact_text
        );
    }
}

#[test]
fn markdown_nested_blocks_do_not_extend_sections_into_following_containers() {
    let source =
        "# Outer 雪\n\n> ## Quoted\n> text\n\n- ## Listed\n  item text\n\n## Following\nend\n";
    let result = output(source);
    for (name, expected) in [
        ("Quoted", "## Quoted\n> text\n"),
        ("Listed", "## Listed\n  item text\n\n"),
        ("Following", "## Following\nend\n"),
    ] {
        let entity = result
            .document()
            .entities
            .iter()
            .find(|entity| entity.canonical_name == name)
            .unwrap();
        let span = entity.evidence.source.as_ref().unwrap().span();
        assert_eq!(
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            expected,
            "{name}"
        );
    }
}

#[test]
fn markdown_empty_headings_own_sections_without_inventing_a_written_definition() {
    let result = output("#\n\nBody\n\n#\n\nOther\n");
    let headings: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::DocumentSection)
        .collect();
    assert_eq!(headings.len(), 2);
    assert_ne!(headings[0].id, headings[1].id);
    assert!(
        headings
            .iter()
            .all(|entity| entity.canonical_name == "<untitled>")
    );
    assert!(
        !result
            .document()
            .occurrences
            .iter()
            .any(|occurrence| occurrence.role == OccurrenceRole::Definition)
    );
}

#[test]
fn markdown_opaque_blocks_do_not_invent_document_headings_or_code_symbols() {
    let source = "# Written\n\n```markdown\n# Fence\n[hidden]: fake.md\n```\n\n    # Indented\n\n<!--\n# Comment\n-->\n\nParagraph with # text.\n";
    let result = output(source);
    let names: BTreeSet<_> = result
        .document()
        .entities
        .iter()
        .map(|entity| entity.canonical_name.as_str())
        .collect();
    assert_eq!(
        names,
        BTreeSet::from([MARKDOWN.path, "Written", "<code-block>"])
    );
    assert_eq!(
        result
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "markdown-embedded-analysis-unavailable")
            .count(),
        3
    );
}

#[test]
fn markdown_excessive_heading_name_remains_a_source_scoped_gap() {
    let source = format!(
        "# {}\n\nBody.\n\n## Visible\nTail.\n",
        "a".repeat(IrLimits::default().max_string_bytes + 1)
    );
    let result = output(&source);
    assert!(
        result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "Visible")
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "<untitled>")
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Entities
                && gap.detail == "declaration-name-unavailable"
                && gap.source.span().start_byte() == 0
                && usize::try_from(gap.source.span().end_byte()).unwrap() == source.len())
    );
}

#[test]
fn markdown_bounded_examples_keep_preflight_and_artifact_identity_demand_equal() {
    let mut source = (0..40)
        .map(|index| format!("~~~rust\nfn example_{index}() {{}}\n~~~\n\n"))
        .collect::<String>();
    source.push_str(&format!(
        "> ~~~rust\n{}> ~~~\n",
        "> let value = 1;\n".repeat(33)
    ));
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, MARKDOWN);
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let demand = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let (result, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert!(result.document().skipped_regions.iter().any(|gap| {
        gap.detail == "markdown-code-budget-unavailable"
            && gap.reason == SkippedRegionReason::ResourceLimit
    }));
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        demand,
        "unchanged bounded source must not change repository identity reservations"
    );
    assert!(result.document().diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "syntax-context-limit"
            && diagnostic.coverage_effect == CoverageStatus::Bounded
    }));
    assert!(
        !result
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "syntax-extraction-limit" })
    );

    let changed = fixture.next_generation();
    let partition = limits_with_syntax_records(artifact.syntax_fact_count() + 128);
    assert!(artifact.is_compatible_with_limits(&partition));
    let next = request(&changed.snapshot, &changed.source, MARKDOWN, &partition);
    let replay = analyzer
        .analyze_from_artifact(
            &next,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let (fresh, _) = analyzer
        .analyze_and_capture(
            &next,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());

    // Intrinsic range exhaustion must not mask simultaneous record clipping.
    let bounded = limits_with_syntax_records(demand);
    let bounded_request = request(&fixture.snapshot, &fixture.source, MARKDOWN, &bounded);
    let (clipped, clipped_artifact) = analyzer
        .analyze_and_capture(
            &bounded_request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert!(
        clipped
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "syntax-extraction-limit" })
    );
    assert!(
        clipped
            .document()
            .skipped_regions
            .iter()
            .any(|gap| { gap.detail == "markdown-code-budget-unavailable" })
    );
    assert!(!clipped_artifact.is_compatible_with_limits(&partition));
    assert!(
        analyzer
            .analyze_from_artifact(
                &next,
                &clipped_artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .is_err()
    );
}

#[test]
fn markdown_required_replay_preserves_ownership_and_scoped_unavailable_analysis() {
    let source =
        "# Guide\n\nUse [entry][ref].\n\n```rust\nfn embedded() {}\n```\n\n[ref]: entry.rs\n";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, MARKDOWN);
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
    let demand = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &initial,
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
    let next = request(&changed.snapshot, &changed.source, MARKDOWN, &bounded);
    let (fresh, retained) = analyzer
        .analyze_and_capture(
            &next,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let replay = analyzer
        .analyze_from_artifact(
            &next,
            &retained,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    let gaps = |result: &AnalysisOutput| {
        result
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail.starts_with("markdown-"))
            .map(|gap| (gap.detail.clone(), gap.domain, gap.source.span()))
            .collect::<BTreeSet<_>>()
    };
    let original_gaps = gaps(&first);
    let replay_gaps = gaps(&replay);
    assert!(
        first
            .document()
            .occurrences
            .iter()
            .any(|site| named_markdown_reference(site.syntax_kind.as_str())
                && matches!(site.target, OccurrenceTarget::Resolved { .. }))
    );
    assert!(
        replay
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-extraction-limit")
    );
    let mut expected_gaps = original_gaps;
    for reference in replay
        .document()
        .occurrences
        .iter()
        .filter(|site| named_markdown_reference(site.syntax_kind.as_str()))
    {
        assert!(matches!(
            reference.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        expected_gaps.insert((
            "markdown-reference-target-unavailable".to_owned(),
            FactDomain::Relations,
            reference.source.span(),
        ));
        assert!(
            !replay
                .document()
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(reference.id))
        );
    }
    assert_eq!(replay_gaps, expected_gaps);
    for (detail, domain, text) in [
        (
            "markdown-link-resolution-unavailable",
            FactDomain::Relations,
            source,
        ),
        (
            "markdown-code-semantics-unavailable",
            FactDomain::Relations,
            "```rust\nfn embedded() {}\n```\n",
        ),
    ] {
        assert!(
            replay.document().skipped_regions.iter().any(|gap| {
                let span = gap.source.span();
                gap.detail == detail
                    && gap.domain == domain
                    && &source[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()]
                        == text
            }),
            "{detail}"
        );
    }
    assert!(first.document().occurrences.iter().any(|occurrence| {
        occurrence.syntax_kind == "markdown.reference_label.reference"
            && occurrence.syntactic_text_hash == content_hash(b"[ref]")
    }));
    assert!(!replay.document().skipped_regions.iter().any(|gap| {
        gap.detail == "markdown-inline-analysis-unavailable"
            || gap.detail == "markdown-inline-parse-unavailable"
    }));
    assert!(
        replay
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "embedded"
                && entity.language == "rust"
                && entity.kind == EntityKind::Function)
    );
    assert!(
        replay
            .document()
            .skipped_regions
            .iter()
            .all(|gap| gap.source.generation() == changed.source.generation())
    );
}

#[test]
fn markdown_repeated_headings_remain_distinct_and_body_edits_preserve_identity() {
    let source = "# Cache\n\nText.\n\n## Entry\n\nFirst.\n\n## Entry\n\nSecond.\n\n[ref]: one.md\n[ref]: two.md\n";
    let before = output(source);
    let after = output(&source.replace("First.", "A longer body with é."));
    let identities = |result: &AnalysisOutput| {
        result
            .document()
            .entities
            .iter()
            .map(|entity| (entity.id, entity.kind, entity.canonical_name.clone()))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        before.document().entities.len(),
        6,
        "{:#?}",
        before.document()
    );
    assert_eq!(identities(&before).len(), 6);
    assert_eq!(identities(&before), identities(&after));
}

#[test]
fn markdown_native_file_censuses_use_only_their_fence_and_keep_host_identity() {
    for ending in ["\n", "\r\n"] {
        let first = format!("owned : Type{ending}owned = Type{ending}");
        let second = format!(
            "owned : Type{ending}owned = Type{ending}reader : Type{ending}reader = owned{ending}"
        );
        let source = format!(
            "# Examples λ😀{ending}{ending}~~~idris{ending}{first}~~~{ending}{ending}~~~idris{ending}{second}~~~{ending}"
        );
        let starts = [source.find(&first).unwrap(), source.find(&second).unwrap()];
        let bodies = [
            starts[0]..starts[0] + first.len(),
            starts[1]..starts[1] + second.len(),
        ];
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, MARKDOWN);
        let fixture = Fixture::new(MARKDOWN, source.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
        let demand = provider
            .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
            .unwrap();
        let (result, artifact) = analyzer
            .analyze_and_capture(
                &initial,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            demand
        );
        assert_eq!(result.document().files.len(), 1);
        assert_eq!(result.document().files[0].language, "markdown");
        let mut symbols = BTreeSet::new();
        for (index, body) in bodies.iter().enumerate() {
            let definitions: Vec<_> = result
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    let span = site.source.span();
                    site.role == OccurrenceRole::Definition
                        && span.start_byte() >= u64::try_from(body.start).unwrap()
                        && span.end_byte() <= u64::try_from(body.end).unwrap()
                })
                .collect();
            assert_eq!(definitions.len(), if index == 0 { 1 } else { 2 });
            for site in definitions {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("written function definition is resolved")
                };
                assert!(
                    symbols.insert(symbol),
                    "separate fences retain distinct owners"
                );
                let entity = result
                    .document()
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.language, "idris");
                assert_eq!(entity.kind, EntityKind::Function);
                let span = site.source.span();
                assert_eq!(
                    &source[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()],
                    entity.canonical_name
                );
                assert_eq!(
                    site.syntactic_text_hash,
                    content_hash(entity.canonical_name.as_bytes())
                );
                assert_eq!(site.source.content_hash(), fixture.source.content_hash());
                assert_eq!(site.source.generation(), fixture.source.generation());
                assert_eq!(site.source.span().file(), fixture.source.span().file());
            }
        }
        assert_eq!(symbols.len(), 3);
        assert!(
            result
                .document()
                .relations
                .iter()
                .all(|edge| edge.predicate != RelationPredicate::Calls)
        );
        let changed = fixture.next_generation();
        let next = request(&changed.snapshot, &changed.source, MARKDOWN, &budget);
        let replay = analyzer
            .analyze_from_artifact(
                &next,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let (fresh, _) = analyzer
            .analyze_and_capture(
                &next,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(replay.document(), fresh.document());
        assert_eq!(replay.report(), fresh.report());
        assert_eq!(provider.stats().checked_out_parsers, 0);
    }
}

#[test]
fn markdown_child_file_text_policy_keeps_physical_names_across_fences_and_encodings() {
    fn request_for<'a>(
        fixture: &'a Fixture,
        budget: &'a AnalysisLimits,
        encoding: &str,
    ) -> AnalysisRequest<'a> {
        AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(MARKDOWN),
            EncodingId::new(if encoding.starts_with("utf-8") {
                "utf-8"
            } else {
                encoding
            })
            .unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            budget,
        )
        .unwrap()
        .with_generated_status(false)
    }
    for ending in ["\n", "\r\n"] {
        let mut text = format!("# Examples λ😀{ending}{ending}");
        let mut bodies = Vec::new();
        for _ in 0..2 {
            text.push_str(&format!("~~~sed{ending}"));
            let start = text.len();
            text.push_str(&format!(":entry{ending}b entry{ending}"));
            bodies.push(start..text.len());
            text.push_str(&format!("~~~{ending}{ending}"));
        }
        text.push_str(&format!(
            "~~~python{ending}def adjacent():{ending}    return 1{ending}~~~{ending}"
        ));
        for encoding in ["utf-8", "utf-8-bom", "utf-16le", "utf-16be"] {
            let mut bytes = match encoding {
                "utf-8" => Vec::new(),
                "utf-8-bom" => vec![0xef, 0xbb, 0xbf],
                "utf-16le" => vec![0xff, 0xfe],
                "utf-16be" => vec![0xfe, 0xff],
                _ => unreachable!(),
            };
            if encoding.starts_with("utf-8") {
                bytes.extend_from_slice(text.as_bytes());
            } else {
                for unit in text.encode_utf16() {
                    bytes.extend_from_slice(&if encoding == "utf-16le" {
                        unit.to_le_bytes()
                    } else {
                        unit.to_be_bytes()
                    });
                }
            }
            let physical = |offset| match encoding {
                "utf-8" => offset,
                "utf-8-bom" => 3 + offset,
                _ => 2 + 2 * text.get(..offset).unwrap().encode_utf16().count(),
            };
            let body_spans = bodies
                .iter()
                .map(|body| physical(body.start)..physical(body.end))
                .collect::<Vec<_>>();
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, MARKDOWN);
            let fixture = Fixture::new(MARKDOWN, &bytes);
            let budget = limits();
            let initial = request_for(&fixture, &budget, encoding);
            let required = provider
                .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
                .unwrap();
            let (result, artifact) = analyzer
                .analyze_and_capture(
                    &initial,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
            validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default())
                .unwrap();
            assert_eq!(
                artifact.required_syntax_fact_count(&deadline()).unwrap(),
                required
            );
            assert_eq!(result.document().files.len(), 1);
            assert_eq!(result.document().files[0].language, "markdown");
            let labels: Vec<_> = result
                .document()
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == "sed" && entity.kind == EntityKind::StatementLabel
                })
                .collect();
            assert_eq!(labels.len(), 2, "{encoding}; {ending:?}");
            assert_ne!(labels[0].id, labels[1].id);
            let mut occupied = BTreeSet::new();
            for label in labels {
                assert_eq!(label.canonical_name, "entry");
                let site = result
                    .document()
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.target == (OccurrenceTarget::Resolved { symbol: label.id })
                    })
                    .unwrap();
                let span = site.source.span();
                let start = usize::try_from(span.start_byte()).unwrap();
                let end = usize::try_from(span.end_byte()).unwrap();
                let body = body_spans
                    .iter()
                    .position(|body| body.start <= start && end <= body.end)
                    .unwrap();
                assert!(occupied.insert(body));
                let written: Vec<u8> = if encoding.starts_with("utf-8") {
                    b"entry".to_vec()
                } else {
                    "entry"
                        .encode_utf16()
                        .flat_map(|unit| {
                            if encoding == "utf-16le" {
                                unit.to_le_bytes()
                            } else {
                                unit.to_be_bytes()
                            }
                        })
                        .collect()
                };
                assert_eq!(&bytes[start..end], written);
                // Spelling hashes use decoded UTF-8; physical bytes and spans remain exact above.
                assert_eq!(site.syntactic_text_hash, content_hash(b"entry"));
                assert_eq!(site.source.content_hash(), fixture.source.content_hash());
                assert_eq!(site.source.generation(), fixture.source.generation());
            }
            assert_eq!(
                result
                    .document()
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.language == "python"
                            && entity.kind == EntityKind::Function
                            && entity.canonical_name == "adjacent"
                    })
                    .count(),
                1
            );
            assert!(
                result
                    .document()
                    .relations
                    .iter()
                    .all(|edge| edge.predicate != RelationPredicate::Calls)
            );
            let changed = fixture.next_generation();
            let next = request_for(&changed, &budget, encoding);
            let replay = analyzer
                .analyze_from_artifact(
                    &next,
                    &artifact,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
            let (fresh, _) = analyzer
                .analyze_and_capture(
                    &next,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
            assert_eq!(replay.document(), fresh.document());
            assert_eq!(replay.report(), fresh.report());
            assert_eq!(provider.stats().checked_out_parsers, 0);
        }
    }
    let result = output("~~~sed\n:wrong\rname\nb wrong\rname\n~~~\n");
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| entity.language == "sed" && entity.kind == EntityKind::StatementLabel)
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "sed-plain-ascii-written-label-surface-unavailable")
    );
}

#[test]
fn markdown_sml_written_parameters_require_their_own_closed_body_frames() {
    use rootlight_adapter_sdk::{
        SyntaxFact, SyntaxFactKind, execute_parse, testkit::MockParseProvider,
    };

    let source = concat!(
        "# Examples\n\n```standard-ml\nfun measure value = value;\n```\n\n",
        "```standard-ml\nfun count amount = amount;\n```\n",
    );
    let native = provider();
    let fixture = Fixture::new(MARKDOWN, source.as_bytes());
    let limits = limits();
    let request = request(&fixture.snapshot, &fixture.source, MARKDOWN, &limits);
    let parsed = execute_parse(
        &native,
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let replay = |facts: Vec<SyntaxFact>| {
        let parser = MockParseProvider::new(
            native.capabilities().clone(),
            facts,
            parsed.diagnostics().to_vec(),
            parsed.report().coverage().clone(),
        )
        .with_syntax_nodes(parsed.report().resources().syntax_nodes());
        let analyzer = TreeSitterAnalyzer::new(
            Arc::new(parser),
            ProducerIdentity::new(
                "markdown-sml-frame-replay",
                "1.0",
                content_hash(b"markdown-sml-frame-replay"),
            )
            .unwrap(),
            language(MARKDOWN),
            MARKDOWN.frontend,
            content_hash(b"markdown-sml-frame-replay-binary"),
        )
        .unwrap();
        execute_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
    };
    let parameter = |result: &AnalysisOutput, name: &str| {
        result
            .document()
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Parameter
                    && entity.language == "standard-ml"
                    && entity.canonical_name == name
            })
            .map(|entity| entity.id)
    };
    let baseline = replay(parsed.facts().to_vec()).unwrap();
    for name in ["value", "amount"] {
        let target = parameter(&baseline, name).unwrap_or_else(|| {
            panic!(
                "native body retains its written parameter {name}: {:#?}",
                parsed.facts()
            )
        });
        let start = u64::try_from(source.find(name).unwrap()).unwrap();
        let definitions: Vec<_> = baseline
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + u64::try_from(name.len()).unwrap()
                    && matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbol == target)
            })
            .collect();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].source.content_hash(),
            content_hash(source.as_bytes())
        );
        assert_eq!(
            definitions[0].source.generation(),
            fixture.source.generation()
        );
    }
    let markers: Vec<_> = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == "sml.closed_standard_basis_context.signature"
        })
        .collect();
    assert_eq!(markers.len(), 2);
    let first = *markers
        .iter()
        .min_by_key(|fact| fact.span().start_byte())
        .unwrap();
    let root = parsed
        .facts()
        .iter()
        .find(|fact| fact.kind() == SyntaxFactKind::Root)
        .unwrap();
    let fresh_id = parsed
        .facts()
        .iter()
        .map(SyntaxFact::local_id)
        .max()
        .unwrap()
        .checked_add(1)
        .unwrap();
    for mode in 0..4 {
        let mut facts = parsed.facts().to_vec();
        match mode {
            0 => facts.retain(|fact| fact.local_id() != first.local_id()),
            1 => facts.push(SyntaxFact::new(
                fresh_id,
                first.parent(),
                first.kind(),
                first.span(),
                first.depth(),
                first.syntax_kind().clone(),
            )),
            2 | 3 => {
                let slot = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == first.local_id())
                    .unwrap();
                *slot = SyntaxFact::new(
                    first.local_id(),
                    if mode == 2 {
                        Some(root.local_id())
                    } else {
                        first.parent()
                    },
                    first.kind(),
                    first.span(),
                    if mode == 2 {
                        root.depth() + 1
                    } else {
                        first.depth()
                    },
                    if mode == 3 {
                        rootlight_adapter_sdk::SyntaxKindLabel::new("wat.header.signature").unwrap()
                    } else {
                        first.syntax_kind().clone()
                    },
                );
            }
            _ => unreachable!(),
        }
        let changed = replay(facts).unwrap();
        assert!(
            parameter(&changed, "value").is_none(),
            "first body mode{mode}"
        );
        assert!(
            parameter(&changed, "amount").is_some(),
            "independent second body mode{mode}"
        );
    }
    for domain in [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ] {
        for marker in &markers {
            assert!(baseline.document().skipped_regions.iter().any(|gap| {
                gap.domain == domain
                    && gap.detail == "sml-standalone-standard-basis-profile-only-incoming-and-project-basis-unqualified"
                    && gap.source.span() == marker.span()
            }));
        }
    }
    assert!(!baseline.document().occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Read
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
    }));
    assert!(
        !baseline
            .document()
            .relations
            .iter()
            .any(|relation| relation.predicate == RelationPredicate::Calls)
    );
}

#[test]
fn markdown_starlark_definitions_keep_frames_without_standalone_reference_authority() {
    let primitive = include_str!("../fixtures/starlark/primitives.bzl");
    for ending in ["\n", "\r\n"] {
        let body = primitive.replace('\n', ending);
        let bad = format!("BROKEN = 1{ending}while True:{ending}    pass{ending}");
        let mut source = format!("# Starlark examples λ😀{ending}{ending}");
        let mut healthy = Vec::new();
        source.push_str(&format!("~~~starlark{ending}"));
        let start = source.len();
        source.push_str(&body);
        healthy.push(start..source.len());
        source.push_str(&format!("~~~{ending}{ending}~~~starlark{ending}"));
        let bad_start = source.len();
        source.push_str(&bad);
        let bad_body = bad_start..source.len();
        source.push_str(&format!("~~~{ending}{ending}~~~starlark{ending}"));
        let start = source.len();
        source.push_str(&body);
        healthy.push(start..source.len());
        source.push_str(&format!("~~~{ending}{ending}Host paragraph λ😀.{ending}"));
        let provider = Arc::new(provider());
        let fixture = Fixture::new(MARKDOWN, source.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, MARKDOWN, &budget);
        let result = analyze(
            &analyzer(&provider, MARKDOWN),
            &initial,
            &ExtensionSupport::default(),
        );
        let document = result.document();
        validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(document.files.len(), 1);
        assert_eq!(document.files[0].language, "markdown");
        assert_eq!(
            document.files[0].content_hash,
            content_hash(source.as_bytes())
        );
        let in_body = |span: SourceSpan, body: &std::ops::Range<usize>| {
            u64::try_from(body.start).unwrap() <= span.start_byte()
                && span.end_byte() <= u64::try_from(body.end).unwrap()
        };
        let mut module_ids = BTreeSet::new();
        for body in &healthy {
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.syntax_kind == "starlark.name.definition"
                        && in_body(site.source.span(), body)
                })
                .collect();
            assert_eq!(definitions.len(), 5);
            for site in definitions {
                assert_eq!(site.source.repository(), fixture.source.repository());
                assert_eq!(site.source.generation(), fixture.source.generation());
                assert_eq!(site.source.content_hash(), fixture.source.content_hash());
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("written definition resolves");
                };
                let entity = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.language, "starlark");
                let span = site.source.span();
                assert_eq!(
                    &source[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()],
                    entity.canonical_name
                );
            }
            let modules: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == "starlark"
                        && entity.kind == EntityKind::Module
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|item| in_body(item.span(), body))
                })
                .collect();
            assert_eq!(modules.len(), 1);
            assert!(
                module_ids.insert(modules[0].id),
                "independent examples have distinct module owners"
            );
            let references: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.syntax_kind.starts_with("starlark.")
                        && in_body(site.source.span(), body)
                })
                .collect();
            assert_eq!(references.len(), 3);
            assert!(
                references
                    .iter()
                    .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. })),
                "a body census does not authenticate the standalone full-file target join"
            );
            assert!(document.skipped_regions.iter().any(|gap| gap.detail
                == "starlark-native-lexical-reference-target-not-uniquely-materialized"
                && in_body(gap.source.span(), body)));
        }
        assert!(
            !document
                .entities
                .iter()
                .filter(|entity| entity.language == "starlark")
                .any(|entity| entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|item| in_body(item.span(), &bad_body))),
            "native-clean overaccepted syntax cannot donate definitions from the unsupported body"
        );
        assert!(
            document
                .relations
                .iter()
                .all(|relation| relation.predicate != RelationPredicate::Calls)
        );
    }
}

#[test]
fn markdown_llvm_complete_body_frames_keep_defined_and_declared_names_without_cross_frame_authority()
 {
    for ending in ["\n", "\r\n"] {
        let body = include_str!("../fixtures/llvm/primitives.ll").replace('\n', ending);
        let bad = format!("declare i32 @same(){ending}define i32 @same() {{ ret i32 0 }}{ending}");
        let mut text = format!("# LLVM examples λ😀{ending}{ending}");
        let mut healthy = Vec::new();
        text.push_str(&format!("~~~llvm{ending}"));
        let start = text.len();
        text.push_str(&body);
        healthy.push(start..text.len());
        text.push_str(&format!("~~~{ending}{ending}~~~llvm{ending}"));
        let start = text.len();
        text.push_str(&bad);
        let rejected = start..text.len();
        text.push_str(&format!("~~~{ending}{ending}~~~llvm{ending}"));
        let start = text.len();
        text.push_str(&body);
        healthy.push(start..text.len());
        text.push_str(&format!("~~~{ending}Host paragraph.{ending}"));
        for encoding in ["utf-8", "utf-16le", "utf-16be"] {
            let mut raw = match encoding {
                "utf-8" => Vec::new(),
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
            let offset = |boundary: usize| {
                if encoding == "utf-8" {
                    boundary
                } else {
                    2 + 2 * text[..boundary].encode_utf16().count()
                }
            };
            let fixture = Fixture::new(MARKDOWN, &raw);
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, MARKDOWN);
            let budget = limits();
            let input = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
                language(MARKDOWN),
                EncodingId::new(encoding).unwrap(),
                Vec::new(),
                AnalysisTier::TierD,
                build_context(),
                &budget,
            )
            .unwrap()
            .with_generated_status(false);
            let demand = provider
                .required_syntax_fact_count(&input.to_parse_request(), &deadline())
                .unwrap();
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
            validate_ir_document(replay.document(), budget.ir(), &ExtensionSupport::default())
                .unwrap();
            let document = replay.document();
            assert_eq!(document.files.len(), 1);
            assert_eq!(document.files[0].language, "markdown");
            assert_eq!(document.files[0].content_hash, content_hash(&raw));
            let mut symbols = BTreeSet::new();
            for range in &healthy {
                let sites: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        let span = site.source.span();
                        matches!(
                            site.role,
                            OccurrenceRole::Definition | OccurrenceRole::Declaration
                        ) && site.syntax_kind.starts_with("llvm.")
                            && span.start_byte() >= u64::try_from(offset(range.start)).unwrap()
                            && span.end_byte() <= u64::try_from(offset(range.end)).unwrap()
                    })
                    .collect();
                assert_eq!(sites.len(), 2, "{encoding} {ending:?}");
                for (name, role, label) in [
                    ("@entry", OccurrenceRole::Definition, "llvm.name.definition"),
                    (
                        "@\"external name\"",
                        OccurrenceRole::Declaration,
                        "llvm.declared_name.definition",
                    ),
                ] {
                    let site = sites
                        .iter()
                        .copied()
                        .find(|site| site.role == role && site.syntax_kind == label)
                        .unwrap();
                    let OccurrenceTarget::Resolved { symbol } = site.target else {
                        panic!("native written LLVM site retains its own frame target");
                    };
                    assert!(
                        symbols.insert(symbol),
                        "equal names in separate fences cannot share owners"
                    );
                    let entity = document
                        .entities
                        .iter()
                        .find(|entity| entity.id == symbol)
                        .unwrap();
                    assert_eq!(entity.kind, EntityKind::Function);
                    assert_eq!(entity.language, "llvm");
                    assert_eq!(entity.canonical_name, name);
                    let expected: Vec<_> = if encoding == "utf-8" {
                        name.as_bytes().to_vec()
                    } else {
                        name.encode_utf16()
                            .flat_map(|unit| {
                                if encoding == "utf-16le" {
                                    unit.to_le_bytes()
                                } else {
                                    unit.to_be_bytes()
                                }
                            })
                            .collect()
                    };
                    let span = site.source.span();
                    assert_eq!(
                        &raw[usize::try_from(span.start_byte()).unwrap()
                            ..usize::try_from(span.end_byte()).unwrap()],
                        expected
                    );
                    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                    assert_eq!(site.source.content_hash(), content_hash(&raw));
                    assert_eq!(site.source.repository(), fixture.source.repository());
                    assert_eq!(site.source.generation(), fixture.source.generation());
                    assert_eq!(span.file(), fixture.source.span().file());
                }
            }
            assert_eq!(symbols.len(), 4);
            assert!(
                !document
                    .entities
                    .iter()
                    .any(|entity| entity.language == "llvm"
                        && entity.evidence.source.as_ref().is_some_and(|source| source
                            .span()
                            .start_byte()
                            >= u64::try_from(offset(rejected.start)).unwrap()
                            && source.span().end_byte()
                                <= u64::try_from(offset(rejected.end)).unwrap()))
            );
            assert!(document.skipped_regions.iter().any(|gap| gap.detail
                == "llvm-complete-native-module-identity-unavailable"
                && gap.source.span().start_byte()
                    >= u64::try_from(offset(rejected.start)).unwrap()
                && gap.source.span().end_byte() <= u64::try_from(offset(rejected.end)).unwrap()));
            assert!(
                document
                    .occurrences
                    .iter()
                    .all(|site| !site.syntax_kind.starts_with("llvm.")
                        || !matches!(
                            site.role,
                            OccurrenceRole::Reference
                                | OccurrenceRole::CallSite
                                | OccurrenceRole::Read
                                | OccurrenceRole::Write
                        ))
            );
            assert!(
                document
                    .relations
                    .iter()
                    .all(|edge| edge.predicate != RelationPredicate::Calls
                        && edge.predicate != RelationPredicate::RefersTo)
            );
            assert_eq!(provider.stats().checked_out_parsers, 0);
        }
    }
}

#[test]
fn markdown_slang_native_backends_keep_physical_names_in_independent_complete_frames() {
    for ending in ["\n", "\r\n"] {
        let plain = include_str!("../fixtures/slang/primitives.slang").replace('\n', ending);
        let compatible = include_str!("../fixtures/slang/blur_0x6F8D57E9.frag.slang")
            .replace("\r\n", "\n")
            .replace('\n', ending);
        let bad = format!(
            "float adjust(float x) {{ return x; }}{ending}float adjust(float x) {{ return x; }}{ending}"
        );
        let mut text = format!("# Shader examples λ😀{ending}{ending}");
        let mut healthy = Vec::new();
        text.push_str(&format!("~~~slang{ending}"));
        let start = text.len();
        text.push_str(&plain);
        healthy.push((start..text.len(), "adjust"));
        text.push_str(&format!("~~~{ending}{ending}~~~slang{ending}"));
        let start = text.len();
        text.push_str(&bad);
        let rejected = start..text.len();
        text.push_str(&format!("~~~{ending}{ending}~~~slang{ending}"));
        let start = text.len();
        text.push_str(&compatible);
        healthy.push((start..text.len(), "main"));
        text.push_str(&format!("~~~{ending}{ending}~~~slang{ending}"));
        let start = text.len();
        text.push_str(&plain);
        healthy.push((start..text.len(), "adjust"));
        text.push_str(&format!("~~~{ending}Host paragraph.{ending}"));
        for encoding in ["utf-8", "utf-16le", "utf-16be"] {
            let mut raw = match encoding {
                "utf-8" => Vec::new(),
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
            let offset = |boundary: usize| {
                if encoding == "utf-8" {
                    boundary
                } else {
                    2 + 2 * text[..boundary].encode_utf16().count()
                }
            };
            let fixture = Fixture::new(MARKDOWN, &raw);
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, MARKDOWN);
            let budget = limits();
            let input = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
                language(MARKDOWN),
                EncodingId::new(encoding).unwrap(),
                Vec::new(),
                AnalysisTier::TierD,
                build_context(),
                &budget,
            )
            .unwrap()
            .with_generated_status(false);
            let (fresh, artifact) = analyzer
                .analyze_and_capture(
                    &input,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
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
            validate_ir_document(replay.document(), budget.ir(), &ExtensionSupport::default())
                .unwrap();
            let document = replay.document();
            assert_eq!(document.files.len(), 1);
            assert_eq!(document.files[0].language, "markdown");
            assert_eq!(document.files[0].content_hash, content_hash(&raw));
            let mut symbols = BTreeSet::new();
            for (range, name) in &healthy {
                let sites: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.syntax_kind == "slang.name.definition"
                            && site.source.span().start_byte() >= offset(range.start) as u64
                            && site.source.span().end_byte() <= offset(range.end) as u64
                    })
                    .collect();
                assert_eq!(sites.len(), 1, "{encoding} {ending:?} {name}");
                let site = sites[0];
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("written function needs its own frame target")
                };
                assert!(
                    symbols.insert(symbol),
                    "equal names in separate fences cannot share owners"
                );
                let entity = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, EntityKind::Function);
                assert_eq!(entity.language, "slang");
                assert_eq!(entity.canonical_name, *name);
                let expected: Vec<_> = if encoding == "utf-8" {
                    name.as_bytes().to_vec()
                } else {
                    name.encode_utf16()
                        .flat_map(|unit| {
                            if encoding == "utf-16le" {
                                unit.to_le_bytes()
                            } else {
                                unit.to_be_bytes()
                            }
                        })
                        .collect()
                };
                let span = site.source.span();
                assert_eq!(
                    &raw[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()],
                    expected
                );
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.source.content_hash(), content_hash(&raw));
                assert_eq!(site.source.repository(), fixture.source.repository());
                assert_eq!(site.source.generation(), fixture.source.generation());
                assert_eq!(span.file(), fixture.source.span().file());
            }
            assert_eq!(symbols.len(), 3);
            assert!(!document.entities.iter().any(|entity| {
                entity.language == "slang"
                    && entity.kind == EntityKind::Function
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        source.span().start_byte() >= offset(rejected.start) as u64
                            && source.span().end_byte() <= offset(rejected.end) as u64
                    })
            }));
            assert!(document.skipped_regions.iter().any(|gap| gap.detail
                == "slang-whole-clean-source-backend-or-supported-owner-unavailable"
                && gap.source.span().start_byte() >= offset(rejected.start) as u64
                && gap.source.span().end_byte() <= offset(rejected.end) as u64));
            assert!(!document.occurrences.iter().any(
                |site| site.syntax_kind.starts_with("slang.")
                    && matches!(
                        site.role,
                        OccurrenceRole::Reference | OccurrenceRole::CallSite
                    )
            ));
            assert!(!document.relations.iter().any(|edge| matches!(
                edge.predicate,
                RelationPredicate::Calls | RelationPredicate::RefersTo
            )));
        }
    }
}

#[test]
fn markdown_jsonnet_bodies_keep_distinct_written_owners_without_standalone_reference_authority() {
    for ending in ["\n", "\r\n"] {
        let body = include_str!("../fixtures/jsonnet/primitives.jsonnet").replace('\n', ending);
        let mut text = format!("# Jsonnet λ😀{ending}{ending}");
        let mut healthy = Vec::new();
        text.push_str(&format!("~~~jsonnet{ending}"));
        let start = text.len();
        text.push_str(&body);
        healthy.push(start..text.len());
        text.push_str(&format!("~~~{ending}{ending}~~~jsonnet{ending}"));
        let start = text.len();
        text.push_str(&format!("local VALUE = null; VALUE ?? 1{ending}"));
        let rejected = start..text.len();
        text.push_str(&format!("~~~{ending}{ending}~~~jsonnet{ending}"));
        let start = text.len();
        text.push_str(&body);
        healthy.push(start..text.len());
        text.push_str(&format!("~~~{ending}Host paragraph.{ending}"));
        for encoding in ["utf-8", "utf-16le", "utf-16be"] {
            let mut raw = match encoding {
                "utf-8" => Vec::new(),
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
            let offset = |boundary: usize| {
                if encoding == "utf-8" {
                    boundary
                } else {
                    2 + 2 * text[..boundary].encode_utf16().count()
                }
            };
            let fixture = Fixture::new(MARKDOWN, &raw);
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, MARKDOWN);
            let budget = limits();
            let input = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
                language(MARKDOWN),
                EncodingId::new(encoding).unwrap(),
                Vec::new(),
                AnalysisTier::TierD,
                build_context(),
                &budget,
            )
            .unwrap()
            .with_generated_status(false);
            let demand = provider
                .required_syntax_fact_count(&input.to_parse_request(), &deadline())
                .unwrap();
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
            validate_ir_document(replay.document(), budget.ir(), &ExtensionSupport::default())
                .unwrap();
            let document = replay.document();
            assert_eq!(document.files.len(), 1);
            assert_eq!(document.files[0].language, "markdown");
            assert_eq!(document.files[0].content_hash, content_hash(&raw));
            let mut owners = BTreeSet::new();
            for body in &healthy {
                let in_body = |span: SourceSpan| {
                    span.start_byte() >= u64::try_from(offset(body.start)).unwrap()
                        && span.end_byte() <= u64::try_from(offset(body.end)).unwrap()
                };
                for (name, kind) in [
                    ("BASE", EntityKind::Variable),
                    ("choose", EntityKind::Function),
                    ("value", EntityKind::Parameter),
                    ("selected", EntityKind::Variable),
                ] {
                    let entities: Vec<_> = document
                        .entities
                        .iter()
                        .filter(|entity| {
                            entity.language == "jsonnet"
                                && entity.kind == kind
                                && entity.canonical_name == name
                                && entity
                                    .evidence
                                    .source
                                    .as_ref()
                                    .is_some_and(|source| in_body(source.span()))
                        })
                        .collect();
                    assert_eq!(entities.len(), 1, "{encoding} {name}");
                    let symbol = entities[0].id;
                    assert!(
                        owners.insert(symbol),
                        "equal names in separate fences keep distinct owners"
                    );
                    let sites: Vec<_> = document
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition
                                && site.target == OccurrenceTarget::Resolved { symbol }
                        })
                        .collect();
                    assert_eq!(sites.len(), 1);
                    let site = sites[0];
                    let span = site.source.span();
                    assert!(in_body(span));
                    let spelling: Vec<_> = if encoding == "utf-8" {
                        name.as_bytes().to_vec()
                    } else {
                        name.encode_utf16()
                            .flat_map(|unit| {
                                if encoding == "utf-16le" {
                                    unit.to_le_bytes()
                                } else {
                                    unit.to_be_bytes()
                                }
                            })
                            .collect()
                    };
                    assert_eq!(
                        &raw[usize::try_from(span.start_byte()).unwrap()
                            ..usize::try_from(span.end_byte()).unwrap()],
                        spelling
                    );
                    assert_eq!(site.source.content_hash(), content_hash(&raw));
                    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                }
                let references: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference
                            && site.syntax_kind.starts_with("jsonnet.")
                            && in_body(site.source.span())
                    })
                    .collect();
                assert_eq!(references.len(), 4);
                assert!(
                    references
                        .iter()
                        .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
                );
                assert!(document.skipped_regions.iter().any(|gap| gap.detail
                    == "jsonnet-native-lexical-reference-target-not-uniquely-materialized"
                    && in_body(gap.source.span())));
            }
            assert_eq!(owners.len(), 8);
            assert!(
                !document
                    .entities
                    .iter()
                    .any(|entity| entity.language == "jsonnet"
                        && entity.evidence.source.as_ref().is_some_and(|source| source
                            .span()
                            .start_byte()
                            >= u64::try_from(offset(rejected.start)).unwrap()
                            && source.span().end_byte()
                                <= u64::try_from(offset(rejected.end)).unwrap()))
            );
            assert!(
                document
                    .relations
                    .iter()
                    .all(|edge| edge.predicate != RelationPredicate::Calls)
            );
            assert_eq!(provider.stats().checked_out_parsers, 0);
        }
    }
}

#[test]
fn markdown_guest_callee_reads_require_a_contiguous_call_head() {
    let source = "> ~~~js\n> tool.consume(\n>   first,\n>   second\n> );\n> tool.omitted\n> (first);\n> ~~~\n";
    let analyzed = output(source);
    let document = analyzed.document();
    for (name, expected) in [("consume", true), ("omitted", false)] {
        let lo = u64::try_from(source.find(name).unwrap()).unwrap();
        let hi = lo + u64::try_from(name.len()).unwrap();
        assert_eq!(
            document
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Read
                    && site.source.span().start_byte() == lo
                    && site.source.span().end_byte() == hi),
            expected,
            "{name}"
        );
    }
}
