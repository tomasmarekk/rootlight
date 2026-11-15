//! Formal receiver identity survives the project layer's independent scope joins.
//! Binding a receiver to a Parameter does not identify a runtime member or value.

use super::*;
use rootlight_ir::{ContainerRef, NormalizedIrDocument, RelationEndpoint};

fn native(fixture: &ProjectFixture) -> rootlight_adapter_sdk::AnalysisOutput {
    let analyzer = TreeSitterAnalyzer::new(
        Arc::new(real_parser()),
        producer_identity(),
        LanguageId::new("typescript").unwrap(),
        "typescript",
        content_hash(b"real-parser-binary"),
    )
    .unwrap();
    let limits = real_parser_limits();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        LanguageId::new("typescript").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &limits,
    )
    .unwrap()
    .with_generated_status(false);
    execute_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap()
}

fn reference(document: &NormalizedIrDocument, full: SourceSpan) -> &rootlight_ir::OccurrenceRecord {
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference && site.source.span() == full)
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 1);
    sites[0]
}

#[test]
fn nested_plain_and_typed_formal_receivers_keep_native_parameter_identity_in_project_output() {
    let text = "function suite() {\nfunction plain(props) { return { tag: props.tag, ['--theme-color']: `${props.color}`, instance: new Widget(props.value) }; }\nfunction typed(props: Config) { return { tag: props.tag, ['--theme-color']: `${props.color}`, instance: new Widget(props.value) }; }\n}";
    for path in ["src/receivers.ts", "src/receivers.tsx"] {
        let fixture = ProjectFixture::new([path], [text], SemanticProjectLanguage::TypeScript);
        let structural = native(&fixture);
        let project = analyze_with_real_parser(&fixture);
        for (document, native_definition) in
            [(structural.document(), true), (project.document(), false)]
        {
            for name in ["plain", "typed"] {
                let owner = document
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Function && entity.canonical_name == name
                    })
                    .unwrap();
                let parameter = document
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Parameter
                            && entity.canonical_name == "props"
                            && entity.container == Some(ContainerRef::Entity(owner.id))
                    })
                    .unwrap();
                let native_parameter = structural
                    .document()
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.evidence.source == parameter.evidence.source
                            && entity.kind == EntityKind::Parameter
                    })
                    .unwrap();
                assert_eq!(parameter.id, native_parameter.id);
                let definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.target
                                == (OccurrenceTarget::Resolved {
                                    symbol: parameter.id,
                                })
                    })
                    .collect::<Vec<_>>();
                assert_eq!(definitions.len(), 1);
                // The standalone project contract uses the defined Parameter as
                // its Definition encloser; native syntax records the Function.
                let expected_definition_owner = if native_definition {
                    owner.id
                } else {
                    parameter.id
                };
                assert_eq!(definitions[0].enclosing, Some(expected_definition_owner));
                assert_eq!(
                    definitions[0].syntax_kind,
                    "typescript.identifier.definition"
                );
                assert_eq!(definitions[0].evidence.source, parameter.evidence.source);
                let start = text.find(&format!("function {name}(")).unwrap();
                let end = start + text[start..].find('\n').unwrap_or(text.len() - start);
                for (offset, _) in text[start..end].match_indices("props.") {
                    let full = span(
                        fixture.snapshots[0].file(),
                        start + offset,
                        start + offset + 5,
                    );
                    let site = reference(document, full);
                    assert_eq!(site.syntax_kind, "typescript.identifier.reference");
                    assert_eq!(site.enclosing, Some(owner.id));
                    assert_eq!(
                        site.target,
                        OccurrenceTarget::Resolved {
                            symbol: parameter.id
                        }
                    );
                    assert_eq!(
                        document
                            .relations
                            .iter()
                            .filter(|edge| {
                                edge.predicate == RelationPredicate::RefersTo
                                    && edge.subject == RelationEndpoint::Occurrence(site.id)
                                    && edge.object == RelationEndpoint::Entity(parameter.id)
                            })
                            .count(),
                        1
                    );
                }
            }
            assert!(
                !document
                    .relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Calls)
            );
            for token in ["props.tag", "props.color", "props.value"] {
                for (start, _) in text.match_indices(token) {
                    let member_start = start + "props.".len();
                    let site = reference(
                        document,
                        span(
                            fixture.snapshots[0].file(),
                            member_start,
                            start + token.len(),
                        ),
                    );
                    assert!(!matches!(site.target, OccurrenceTarget::Resolved { .. }));
                }
            }
        }
    }
}

#[test]
fn refused_native_bodies_do_not_publish_formal_certainty_or_change_project_shadowing() {
    let text = "function suite() { function changed(props) { props = replacement; return props.tag; } function shadowed(props) { { const props = replacement; return props.tag; } } }";
    let fixture = ProjectFixture::new(
        ["src/refusals.ts"],
        [text],
        SemanticProjectLanguage::TypeScript,
    );
    let structural = native(&fixture);
    let project = analyze_with_real_parser(&fixture);
    for (ordinal, (start, _)) in text.match_indices("props.tag").enumerate() {
        let full = span(fixture.snapshots[0].file(), start, start + 5);
        assert!(!matches!(
            reference(structural.document(), full).target,
            OccurrenceTarget::Resolved { .. }
        ));
        let site = reference(project.document(), full);
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("project lexical ownership remains independently provable")
        };
        let target = project
            .document()
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(
            target.kind,
            if ordinal == 0 {
                EntityKind::Parameter
            } else {
                EntityKind::Variable
            }
        );
        assert_eq!(target.canonical_name, "props");
        let member = reference(
            project.document(),
            span(fixture.snapshots[0].file(), start + 6, start + 9),
        );
        assert!(!matches!(member.target, OccurrenceTarget::Resolved { .. }));
    }
}
