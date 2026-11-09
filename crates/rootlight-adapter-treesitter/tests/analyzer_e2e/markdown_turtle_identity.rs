//! Source-owned RDF names retain their expanded identities within each example.
//! Prefix contexts and repeated data addresses cannot cross Markdown fences.

use super::*;

#[test]
fn markdown_rdf_fences_keep_local_prefixes_and_distinct_data_identities() {
    for child_language in ["turtle", "trig"] {
        let mut text = String::from("# Examples λ😀\r\n\r\n");
        let mut frames = Vec::new();
        for prefix in [
            Some("https://first.example/"),
            Some("https://second.example/"),
            Some("https://first.example/"),
            None,
        ] {
            let fence_start = text.len();
            text.push_str(&format!("~~~~~~~~{child_language}\r\n"));
            let start = text.len();
            if let Some(prefix) = prefix {
                text.push_str(&format!("@prefix ex: <{prefix}> .\r\n"));
            }
            text.push_str("@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\r\n");
            let declaration = text.len();
            text.push_str("ex:Record a rdfs:Class .\r\n");
            let body = start..text.len();
            text.push_str("~~~~~~~~\r\n\r\n");
            frames.push((fence_start..text.len() - 2, body, declaration, prefix));
        }
        for encoding in ["utf-8", "utf-16le"] {
            let raw = if encoding == "utf-8" {
                text.as_bytes().to_vec()
            } else {
                let mut raw = vec![0xff, 0xfe];
                for unit in text.encode_utf16() {
                    raw.extend_from_slice(&unit.to_le_bytes());
                }
                raw
            };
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
            let result = analyze(
                &analyzer(&provider, MARKDOWN),
                &initial,
                &ExtensionSupport::default(),
            );
            let document = result.document();
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
            let classes: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == child_language && entity.kind == EntityKind::Class
                })
                .collect();
            assert_eq!(classes.len(), 3, "{child_language}/{encoding}");
            assert_eq!(
                classes
                    .iter()
                    .map(|entity| entity.id)
                    .collect::<BTreeSet<_>>()
                    .len(),
                3,
                "repeated written IRIs retain their own fence identity"
            );
            for (fence, body, declaration, prefix) in &frames {
                let body_span = SourceSpan::new(
                    fixture.source.span().file(),
                    physical(body.start),
                    physical(body.end),
                )
                .unwrap();
                let inside = |source: &SourceRef| {
                    let span = source.span();
                    span.file() == body_span.file()
                        && span.start_byte() >= body_span.start_byte()
                        && span.end_byte() <= body_span.end_byte()
                };
                let matching: Vec<_> = classes
                    .iter()
                    .copied()
                    .filter(|entity| entity.evidence.source.as_ref().is_some_and(inside))
                    .collect();
                let Some(prefix) = prefix else {
                    assert!(matching.is_empty(), "another fence cannot provide ex:");
                    continue;
                };
                assert_eq!(matching.len(), 1);
                let entity = matching[0];
                assert_eq!(entity.canonical_name, "ex:Record");
                assert_eq!(entity.qualified_name, format!("{prefix}Record"));
                let modules: Vec<_> = document
                    .entities
                    .iter()
                    .filter(|module| {
                        module.kind == EntityKind::Module
                            && (if child_language == "turtle" {
                                module.language == "markdown"
                                    && module.canonical_name == "<code-block>"
                            } else {
                                module.language == child_language
                            })
                            && module.evidence.source.as_ref().is_some_and(|source| {
                                let span = source.span();
                                span.file() == body_span.file()
                                    && (if child_language == "turtle" {
                                        span.start_byte() == physical(fence.start)
                                            && span.end_byte() == physical(fence.end)
                                    } else {
                                        span == body_span
                                    })
                            })
                    })
                    .collect();
                assert_eq!(modules.len(), 1);
                assert!(document.relations.iter().any(|relation| {
                    relation.predicate == RelationPredicate::Contains
                        && relation.subject == RelationEndpoint::Entity(modules[0].id)
                        && relation.object == RelationEndpoint::Entity(entity.id)
                }));
                let definition_span = SourceSpan::new(
                    body_span.file(),
                    physical(*declaration),
                    physical(*declaration + "ex:Record".len()),
                )
                .unwrap();
                let definitions: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source.span() == definition_span
                            && matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbol == entity.id)
                    })
                    .collect();
                assert_eq!(definitions.len(), 1);
                assert_eq!(
                    definitions[0].syntactic_text_hash,
                    content_hash(b"ex:Record")
                );
                for source in [
                    entity.evidence.source.as_ref().unwrap(),
                    &definitions[0].source,
                ] {
                    assert!(inside(source));
                    assert_eq!(source.repository(), fixture.source.repository());
                    assert_eq!(source.generation(), fixture.source.generation());
                    assert_eq!(source.content_hash(), content_hash(&raw));
                }
                let module_source = modules[0].evidence.source.as_ref().unwrap();
                assert_eq!(module_source.repository(), fixture.source.repository());
                assert_eq!(module_source.generation(), fixture.source.generation());
                assert_eq!(module_source.content_hash(), content_hash(&raw));
            }
        }
    }
}
