//! CSS declaration tests retain property names, rule ownership and source witnesses.
//! Ordinary and custom declarations share the CSS property kind and identity admission.

use super::*;

fn text<'a>(source: &'a str, reference: &SourceRef) -> &'a str {
    source
        .get(
            usize::try_from(reference.span().start_byte()).unwrap()
                ..usize::try_from(reference.span().end_byte()).unwrap(),
        )
        .unwrap()
}

fn output(source: &str) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let fixture = Fixture::new(CSS_CASE, source.as_bytes());
    let limits = limits();
    let result = analyze(
        &analyzer(&provider, CSS_CASE),
        &request(&fixture.snapshot, &fixture.source, CSS_CASE, &limits),
        &ExtensionSupport::default(),
    );
    validate_ir_document(result.document(), limits.ir(), &ExtensionSupport::default()).unwrap();
    result
}

fn entity_at<'a>(
    document: &'a rootlight_ir::NormalizedIrDocument,
    source: &str,
    name: &str,
    kind: EntityKind,
    start: usize,
) -> &'a rootlight_ir::EntityRecord {
    let definitions = document
        .occurrences
        .iter()
        .filter(|row| {
            row.role == OccurrenceRole::Definition
                && row.source.span().start_byte() == u64::try_from(start).unwrap()
                && text(source, &row.source) == name
        })
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1, "exact {name} definition at {start}");
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("a written definition must target its own entity");
    };
    let entity = document
        .entities
        .iter()
        .find(|row| row.id == symbol)
        .unwrap();
    assert_eq!(entity.canonical_name, name);
    assert_eq!(entity.kind, kind);
    assert_eq!(
        definitions[0].source.content_hash(),
        content_hash(source.as_bytes())
    );
    entity
}

#[test]
fn css_ordinary_properties_retain_exact_rule_ownership() {
    let source = "html {\n  line-height: 1.15; /* 1 */\n}\nbody {\n  margin: 0;\n}\n";
    let result = output(source);
    let document = result.document();
    for (owner, name, declaration) in [
        ("html", "line-height", "line-height: 1.15;"),
        ("body", "margin", "margin: 0;"),
    ] {
        let parent = entity_at(
            document,
            source,
            owner,
            EntityKind::StyleRule,
            source.find(owner).unwrap(),
        );
        let property = entity_at(
            document,
            source,
            name,
            EntityKind::Property,
            source.find(name).unwrap(),
        );
        assert_eq!(
            text(source, property.evidence.source.as_ref().unwrap()),
            declaration
        );
        assert_eq!(
            property.container,
            Some(rootlight_ir::ContainerRef::Entity(parent.id))
        );
        assert!(
            document.relations.iter().any(|row| {
                row.predicate == RelationPredicate::Contains
                    && row.subject == RelationEndpoint::Entity(parent.id)
                    && row.object == RelationEndpoint::Entity(property.id)
                    && row.evidence.source.as_ref().is_some_and(|reference| {
                        reference.content_hash() == content_hash(source.as_bytes())
                            && text(source, reference).contains(name)
                    })
            }),
            "{owner} contains the source-backed {name} property"
        );
    }
}

#[test]
fn css_repeated_selectors_keep_distinct_written_property_owners() {
    let source = ".card { color: red; }\n.other { border: none; }\n.card { color: blue; }\n";
    let result = output(source);
    let document = result.document();
    let rules = source
        .match_indices(".card")
        .map(|(start, _)| entity_at(document, source, ".card", EntityKind::StyleRule, start))
        .collect::<Vec<_>>();
    let properties = source
        .match_indices("color:")
        .map(|(start, _)| entity_at(document, source, "color", EntityKind::Property, start))
        .collect::<Vec<_>>();
    assert_ne!(rules[0].id, rules[1].id);
    assert_ne!(properties[0].id, properties[1].id);
    for (rule, property) in rules.iter().zip(properties) {
        assert_eq!(
            property.container,
            Some(rootlight_ir::ContainerRef::Entity(rule.id))
        );
        let owner = rule.evidence.source.as_ref().unwrap().span();
        let declaration = property.evidence.source.as_ref().unwrap().span();
        assert!(
            owner.start_byte() <= declaration.start_byte()
                && declaration.end_byte() <= owner.end_byte()
        );
        assert!(document.relations.iter().any(|edge| {
            edge.subject == RelationEndpoint::Entity(rule.id)
                && edge.predicate == RelationPredicate::Contains
                && edge.object == RelationEndpoint::Entity(property.id)
        }));
    }
}

#[test]
fn css_properties_keep_contexts_duplicates_and_value_boundaries() {
    let source = concat!(
        ".card, .tile { color: red; color: blue; --Accent: green; content: 'fake: value'; width: calc(100% - var(--Accent)); }\n",
        "@media print { .card, .tile { color: black; } }\n",
        "@font-face { font-family: 'First'; src: url(first.woff); }\n",
        "@font-face { font-family: 'Second'; src: url(second.woff); }\n",
        "/* phantom: value; .fake { hidden: red; } */\n",
    );
    let result = output(source);
    let document = result.document();
    let colors = source
        .match_indices("color:")
        .map(|(start, _)| entity_at(document, source, "color", EntityKind::Property, start))
        .collect::<Vec<_>>();
    assert_eq!(colors.len(), 3);
    assert_eq!(colors[0].id, colors[1].id);
    assert_ne!(colors[0].id, colors[2].id);
    for (position, owner_start) in [(0, 0), (2, source.find("@media print { ").unwrap() + 15)] {
        let owner = entity_at(
            document,
            source,
            ".card, .tile",
            EntityKind::StyleRule,
            owner_start,
        );
        assert_eq!(
            colors[position].container,
            Some(rootlight_ir::ContainerRef::Entity(owner.id))
        );
        assert!(
            document
                .relations
                .iter()
                .any(|row| row.predicate == RelationPredicate::Contains
                    && row.subject == RelationEndpoint::Entity(owner.id)
                    && row.object == RelationEndpoint::Entity(colors[position].id))
        );
    }
    entity_at(
        document,
        source,
        "--Accent",
        EntityKind::Property,
        source.find("--Accent").unwrap(),
    );
    let descriptors = source
        .match_indices("font-family:")
        .map(|(start, _)| entity_at(document, source, "font-family", EntityKind::Property, start))
        .collect::<Vec<_>>();
    assert_eq!(descriptors.len(), 2);
    assert_ne!(
        descriptors[0].id, descriptors[1].id,
        "repeated font-face blocks own distinct descriptors"
    );
    for ((start, name), descriptor) in source.match_indices("@font-face").zip(descriptors) {
        let owner = entity_at(document, source, name, EntityKind::Namespace, start);
        assert_eq!(
            descriptor.container,
            Some(rootlight_ir::ContainerRef::Entity(owner.id))
        );
        assert!(document.relations.iter().any(|row| {
            row.predicate == RelationPredicate::Contains
                && row.subject == RelationEndpoint::Entity(owner.id)
                && row.object == RelationEndpoint::Entity(descriptor.id)
        }));
    }
    assert!(document.entities.iter().all(|row| !matches!(
        row.canonical_name.as_str(),
        "fake" | ".fake" | "value" | "phantom" | "hidden" | "calc" | "var" | "url"
    )));
    assert!(
        !document
            .relations
            .iter()
            .any(|row| row.predicate == RelationPredicate::Calls)
    );
    let changed = format!(
        ".unrelated {{ height: 1px; }}\n{}",
        source
            .replace("blue", "cyan")
            .replace("first.woff", "other.woff")
    );
    let changed_output = output(&changed);
    let before = document
        .entities
        .iter()
        .map(|row| row.id)
        .collect::<BTreeSet<_>>();
    let after = changed_output
        .document()
        .entities
        .iter()
        .map(|row| row.id)
        .collect::<BTreeSet<_>>();
    assert!(
        before.is_subset(&after),
        "value edits and unrelated siblings preserve identities"
    );
}

#[test]
fn css_properties_survive_optional_fact_capacity_and_reject_identity_overflow() {
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, CSS_CASE);
    let source = ".card { color: red; --Accent: blue; }\n/* optional documentation */\n/* another optional comment */\n";
    let fixture = Fixture::new(CSS_CASE, source.as_bytes());
    let full_limits = limits();
    let full_request = request(&fixture.snapshot, &fixture.source, CSS_CASE, &full_limits);
    let artifact = analyzer
        .prepare_artifact(&full_request, &deadline())
        .unwrap();
    let required = artifact.required_syntax_fact_count(&deadline()).unwrap();
    assert_eq!(
        required,
        provider
            .required_syntax_fact_count(&full_request.to_parse_request(), &deadline())
            .unwrap()
    );
    assert!(artifact.syntax_fact_count() > required);
    let bounded_limits = limits_with_syntax_records(required);
    let bounded_request = request(
        &fixture.snapshot,
        &fixture.source,
        CSS_CASE,
        &bounded_limits,
    );
    let bounded = analyze(&analyzer, &bounded_request, &ExtensionSupport::default());
    entity_at(
        bounded.document(),
        source,
        "color",
        EntityKind::Property,
        source.find("color").unwrap(),
    );
    entity_at(
        bounded.document(),
        source,
        "--Accent",
        EntityKind::Property,
        source.find("--Accent").unwrap(),
    );
    assert!(
        bounded
            .document()
            .diagnostics
            .iter()
            .any(|row| row.code == "syntax-extraction-limit")
    );
    let insufficient = limits_with_syntax_records(required - 1);
    assert!(
        analyzer
            .prepare_artifact(
                &request(&fixture.snapshot, &fixture.source, CSS_CASE, &insufficient),
                &deadline()
            )
            .is_err(),
        "required declarations must not be downgraded to optional facts"
    );
}

#[test]
fn css_escaped_properties_preserve_raw_names_and_property_kind() {
    let names = [r"\2d-foo", r"-\2d foo", r"\00002d\00002dfoo", r"\-\-foo"];
    let source = format!(
        ":root {{ {} \\63 olor: red; \\2e-foo: blue; }}\n",
        names.map(|name| format!("{name}: red;")).join(" ")
    );
    let result = output(&source);
    for name in names {
        entity_at(
            result.document(),
            &source,
            name,
            EntityKind::Property,
            source.find(name).unwrap(),
        );
    }
    for name in [r"\63 olor", r"\2e-foo"] {
        entity_at(
            result.document(),
            &source,
            name,
            EntityKind::Property,
            source.find(name).unwrap(),
        );
    }
}

#[test]
fn css_written_font_names_navigate_to_one_same_stylesheet_descriptor() {
    let source = concat!(
        "@font-face { font-family: 'Compass'; src: url(compass.woff2); }\n",
        ".first { font: normal normal normal 16px/1 COMPASS; }\n",
        ".second { font-family: compass; }\n",
        ".variable { font-family: var(--Compass); }\n",
        ".system { font: caption; }\n",
        ".external { font-family: Foreign; }\n",
    );
    let output = output(source);
    let document = output.document();
    let descriptor = entity_at(
        document,
        source,
        "font-family",
        EntityKind::Property,
        source.find("font-family").unwrap(),
    );
    let written: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind.starts_with("css.named_family_"))
        .collect();
    assert_eq!(written.len(), 3);
    let expected = [
        ("'Compass'", 1, "Compass", OccurrenceRole::Declaration),
        ("COMPASS", 0, "COMPASS", OccurrenceRole::Reference),
        ("compass;", 0, "compass", OccurrenceRole::Reference),
    ];
    for (raw, skip, spelling, role) in expected {
        let start = u64::try_from(source.find(raw).unwrap() + skip).unwrap();
        let site = written
            .iter()
            .find(|site| site.source.span().start_byte() == start)
            .unwrap();
        assert_eq!(text(source, &site.source), spelling);
        assert_eq!(site.role, role);
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved {
                symbol: descriptor.id
            }
        );
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == RelationPredicate::RefersTo
            })
            .collect::<Vec<_>>();
        if role == OccurrenceRole::Reference {
            let [edge] = edges.as_slice() else {
                panic!("expected one source edge")
            };
            assert_eq!(edge.object, RelationEndpoint::Entity(descriptor.id));
            assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
        } else {
            assert!(edges.is_empty());
        }
    }
}

#[test]
fn css_repeated_font_faces_do_not_select_one_descriptor() {
    let source = concat!(
        "@font-face { font-family: Compass; src: url(a.woff2); }\n",
        "@font-face { font-family: compass; src: url(b.woff2); font-weight: bold; }\n",
        ".card { font-family: Compass; }\n",
    );
    let result = output(source);
    assert!(
        result
            .document()
            .occurrences
            .iter()
            .all(|site| { site.syntax_kind != "css.named_family_use.reference" })
    );
}
