//! Project JSX ownership keeps one declaration per written element and attribute.
//! Exact source evidence distinguishes otherwise identical sibling names.

use super::*;
use rootlight_ids::SymbolId;
use rootlight_ir::{ContainerRef, RelationEndpoint};

const FIRST: &str = "<canvas hook='previous' />";
const LATER: &str = "<canvas hook={() => { state.value = input; }} />";

#[test]
fn native_and_project_jsx_sites_keep_one_identity_for_each_written_owner() {
    let source = concat!(
        "visit(<panel render={entry => entry} />); ",
        "visit(<panel render={entry => entry} />); ",
        "visit(() => <badge hint='first' />); ",
        "visit(() => <badge hint='second' />);"
    );
    for (path, language) in [
        ("src/view.tsx", SemanticProjectLanguage::TypeScript),
        ("src/view.jsx", SemanticProjectLanguage::JavaScript),
    ] {
        let fixture = ProjectFixture::new([path], [source], language);
        let declarations = assert_bounded_project_preserves_structural_declarations(&fixture);
        for (kind, name) in [
            (EntityKind::MarkupElement, "panel"),
            (EntityKind::MarkupAttribute, "render"),
            (EntityKind::Parameter, "entry"),
            (EntityKind::MarkupElement, "badge"),
            (EntityKind::MarkupAttribute, "hint"),
        ] {
            assert!(
                declarations.contains(&(kind, name.to_owned())),
                "{path}: {name}"
            );
        }
    }
}

fn analyze_markup(
    path: &str,
    language: SemanticProjectLanguage,
    source: &str,
    written: &[(&str, &str)],
) -> Vec<(SymbolId, SymbolId)> {
    let fixture = ProjectFixture::new([path], [source], language);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    assert_eq!(file.content_hash, content_hash(source.as_bytes()));

    let lookup = |kind, name: &str, start, text: &str, name_start| {
        let declaration = span(file.id, start, start + text.len());
        let name_span = span(file.id, name_start, name_start + name.len());
        let entities: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == kind
                    && entity.canonical_name == name
                    && entity.evidence.source.as_ref().is_some_and(|evidence| {
                        evidence.span() == declaration
                            && evidence.content_hash() == file.content_hash
                    })
            })
            .collect();
        assert_eq!(entities.len(), 1, "{path} {kind:?} {text}");
        let entity = entities[0];
        assert_eq!(entity.tier, AnalysisTier::TierB);
        let definitions: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition && site.source.span() == name_span
            })
            .collect();
        assert_eq!(definitions.len(), 1, "{path} {kind:?} {name_span:?}");
        assert_eq!(
            definitions[0].syntax_kind,
            format!("{}.jsx_name.definition", file.language)
        );
        assert_eq!(
            definitions[0].target,
            OccurrenceTarget::Resolved { symbol: entity.id }
        );
        assert_eq!(definitions[0].enclosing, Some(entity.id));
        entity
    };

    let ids: Vec<_> = written
        .iter()
        .map(|&(tag, attribute)| {
            let tag_start = source.find(tag).unwrap();
            let attribute_start = tag_start + tag.find(attribute).unwrap();
            let element = lookup(
                EntityKind::MarkupElement,
                "canvas",
                tag_start,
                tag,
                tag_start + 1,
            );
            let attribute = lookup(
                EntityKind::MarkupAttribute,
                "hook",
                attribute_start,
                attribute,
                attribute_start,
            );
            assert_eq!(attribute.container, Some(ContainerRef::Entity(element.id)));
            for predicate in [RelationPredicate::Declares, RelationPredicate::Contains] {
                let relations: Vec<_> = document
                    .relations
                    .iter()
                    .filter(|relation| {
                        relation.predicate == predicate
                            && relation.object == RelationEndpoint::Entity(attribute.id)
                    })
                    .collect();
                assert_eq!(
                    relations.len(),
                    1,
                    "{path} {predicate:?} at {attribute_start}"
                );
                assert_eq!(relations[0].subject, RelationEndpoint::Entity(element.id));
                assert_eq!(relations[0].evidence.source, attribute.evidence.source);
            }
            (element.id, attribute.id)
        })
        .collect();
    if let Some(start) = source.find("state.value") {
        let name_start = start + "state.".len();
        let terminal = span(file.id, name_start, name_start + "value".len());
        let references: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span() == terminal
                    && site.syntax_kind == format!("{}.member_name.reference", file.language)
            })
            .collect();
        assert_eq!(references.len(), 1, "{path} terminal member");
        let reference = references[0];
        assert_eq!(reference.enclosing, Some(ids.last().unwrap().1));
        assert!(matches!(
            reference.target,
            OccurrenceTarget::Unresolved { .. }
        ));
    }
    ids
}

#[test]
fn repeated_jsx_elements_keep_each_written_site_and_callback_owner() {
    for (path, language) in [
        ("src/view.tsx", SemanticProjectLanguage::TypeScript),
        ("src/view.jsx", SemanticProjectLanguage::JavaScript),
    ] {
        let prefix = "const state = { value: 0 }; function draw(input) {";
        let original = format!("{prefix} {FIRST}; {LATER}; }}");
        let single = format!("{prefix} {FIRST}; }}");
        let first = (FIRST, "hook='previous'");
        let later = (LATER, "hook={() => { state.value = input; }}");
        let original_ids = analyze_markup(path, language, &original, &[first, later]);
        assert_ne!(original_ids[0].0, original_ids[1].0);
        assert_ne!(original_ids[0].1, original_ids[1].1);
        assert_eq!(
            analyze_markup(path, language, &single, &[first]),
            original_ids[..1]
        );

        let edited_later = "<canvas hook={() => { state.value = input + 1; }} />";
        let edited = format!("{prefix} <aside unrelated />; {FIRST}; {edited_later}; }}");
        assert_eq!(
            analyze_markup(
                path,
                language,
                &edited,
                &[
                    first,
                    (edited_later, "hook={() => { state.value = input + 1; }}")
                ],
            ),
            original_ids,
        );
    }
}

#[test]
fn repeated_jsx_attributes_keep_distinct_identity_in_one_element() {
    for (path, language) in [
        ("src/view.tsx", SemanticProjectLanguage::TypeScript),
        ("src/view.jsx", SemanticProjectLanguage::JavaScript),
    ] {
        let source = "function draw() { return <canvas hook='first' hook='second' />; }";
        let fixture = ProjectFixture::new([path], [source], language);
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let attributes: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::MarkupAttribute)
            .collect();
        assert_eq!(attributes.len(), 2, "{path}: both written attributes");
        assert_ne!(attributes[0].id, attributes[1].id);
        assert_eq!(attributes[0].container, attributes[1].container);
        for text in ["hook='first'", "hook='second'"] {
            let start = source.find(text).unwrap();
            let file = document
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap();
            let expected = span(file.id, start, start + text.len());
            let attribute = attributes
                .iter()
                .find(|entity| entity.evidence.source.as_ref().unwrap().span() == expected)
                .unwrap();
            assert!(document.occurrences.iter().any(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span() == span(file.id, start, start + "hook".len())
                    && site.target
                        == OccurrenceTarget::Resolved {
                            symbol: attribute.id,
                        }
                    && site.enclosing == Some(attribute.id)
            }));
        }
    }
}
