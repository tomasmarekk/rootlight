//! Project fallback preserves shorthand reads without counterfeiting native fields.
//! Native and service analysis own source-object bundles and their Definitions.

use super::*;
use rootlight_ir::{ContainerRef, NormalizedIrDocument};

fn no_native_fallback(document: &NormalizedIrDocument) {
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field
                || entity.canonical_name == "<object-literal>")
    );
    assert!(!document.occurrences.iter().any(|site| {
        site.syntax_kind
            .starts_with("typescript.source_object_shorthand_field.")
            || site.syntax_kind == "typescript.source_object_shape.definition"
    }));
}

#[test]
fn project_shorthand_reads_resolve_outer_and_shadowed_values_without_field_candidates() {
    let text = "const value = 1; export const object = { value, value, nested: { value }, run(value) { return { value }; } };";
    for path in ["src/shorthand.ts", "src/shorthand.tsx"] {
        let fixture = ProjectFixture::new([path], [text], SemanticProjectLanguage::TypeScript);
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        no_native_fallback(document);
        let variable = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "value")
            .unwrap();
        let method = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "run")
            .unwrap();
        let parameter = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Parameter && entity.canonical_name == "value")
            .unwrap();
        assert_eq!(parameter.container, Some(ContainerRef::Entity(method.id)));
        let starts = [
            text.find("{ value,").unwrap() + 2,
            text.find("value, nested").unwrap(),
            text.find("{ value },").unwrap() + 2,
            text.rfind("{ value }").unwrap() + 2,
        ];
        for (ordinal, start) in starts.into_iter().enumerate() {
            let full = span(fixture.snapshots[0].file(), start, start + 5);
            let reads = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference && site.source.span() == full)
                .collect::<Vec<_>>();
            assert_eq!(
                reads.len(),
                1,
                "the same-span native NAME must not hide its value read"
            );
            let expected = if ordinal == 3 {
                parameter.id
            } else {
                variable.id
            };
            assert_eq!(
                reads[0].target,
                OccurrenceTarget::Resolved { symbol: expected }
            );
            if ordinal == 3 {
                assert_eq!(reads[0].enclosing, Some(method.id));
            }
            assert!(
                !document
                    .occurrences
                    .iter()
                    .any(|site| site.role == OccurrenceRole::Definition
                        && site.source.span() == full)
            );
        }
        let before = "const value = 1; export const object = { run(value) { return value } };";
        let baseline = ProjectFixture::new([path], [before], SemanticProjectLanguage::TypeScript);
        let old = analyze_with_real_parser(&baseline);
        let old_method = old
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "run")
            .unwrap();
        assert_eq!(method.id, old_method.id);
        assert_eq!(method.container, old_method.container);
    }
}

#[test]
fn escaped_shorthand_and_assignment_patterns_preserve_existing_reference_records() {
    let text = "const value = 1; const object = { \\u0076alue }; let promise, cb; ({ promise, cb } = incoming);";
    let fixture = ProjectFixture::new(
        ["src/opaque.ts"],
        [text],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    no_native_fallback(output.document());
    for (token, length) in [("\\u0076alue", 10), ("promise, cb", 7), ("cb } =", 2)] {
        let start = text.rfind(token).unwrap();
        let full = span(fixture.snapshots[0].file(), start, start + length);
        assert_eq!(
            output
                .document()
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference && site.source.span() == full)
                .count(),
            1
        );
        assert!(
            !output
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition && site.source.span() == full)
        );
    }
}
