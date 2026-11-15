//! Project fallback preserves computed-key evaluation without native Field claims.
//! Exact source-object structure is retained by the native/service merge instead.

use super::*;
use rootlight_ir::{ContainerRef, NormalizedIrDocument};

fn no_counterfeit_fields(document: &NormalizedIrDocument) {
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field
                || entity.canonical_name == "<object-literal>")
    );
    assert!(!document.occurrences.iter().any(|site| {
        site.syntax_kind
            .starts_with("typescript.source_object_computed_field.")
            || site.syntax_kind == "typescript.source_object_shape.definition"
    }));
}

#[test]
fn computed_keys_preserve_outer_and_shadowed_project_bindings_without_native_fallback() {
    let text = "const key='x', value=1; export const object={ [key]: value, [(key as string)]: value, [key]: value, run(key) { return { [key]: value }; } };";
    for path in ["src/computed.ts", "src/computed.tsx"] {
        let fixture = ProjectFixture::new([path], [text], SemanticProjectLanguage::TypeScript);
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        no_counterfeit_fields(document);
        let variable = |name| {
            document
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == name)
                .unwrap()
                .id
        };
        let method = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "run")
            .unwrap();
        let parameter = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Parameter && entity.canonical_name == "key")
            .unwrap();
        assert_eq!(parameter.container, Some(ContainerRef::Entity(method.id)));
        let key_sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.syntactic_text_hash == content_hash(b"key")
            })
            .collect::<Vec<_>>();
        assert_eq!(key_sites.len(), 4);
        let nested_start = text.rfind("[key]").unwrap() + 1;
        for site in key_sites {
            let nested = site.source.span()
                == span(fixture.snapshots[0].file(), nested_start, nested_start + 3);
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: if nested {
                        parameter.id
                    } else {
                        variable("key")
                    }
                }
            );
            if nested {
                assert_eq!(site.enclosing, Some(method.id));
            }
        }
        let values = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.syntactic_text_hash == content_hash(b"value")
            })
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 4);
        assert!(values.iter().all(|site| site.target
            == OccurrenceTarget::Resolved {
                symbol: variable("value")
            }));
        let baseline = ProjectFixture::new(
            [path],
            ["const key='x', value=1; export const object={ run(key) { return {}; } };"],
            SemanticProjectLanguage::TypeScript,
        );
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
fn complex_key_calls_and_member_reads_remain_expression_records() {
    let text = "const key='x', value=1, keys=source; const object={ [keys.item]: value, [choose(key)]: value };";
    let fixture = ProjectFixture::new(
        ["src/complex.ts"],
        [text],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    no_counterfeit_fields(document);
    for (token, offset, length, role) in [
        ("[keys.item]", 1, 4, OccurrenceRole::Reference),
        (".item]", 1, 4, OccurrenceRole::Reference),
        ("choose(key)", 0, 6, OccurrenceRole::CallSite),
        ("choose(key)", 7, 3, OccurrenceRole::Reference),
    ] {
        let start = text.find(token).unwrap() + offset;
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.role == role
                    && site.source.span()
                        == span(fixture.snapshots[0].file(), start, start + length))
                .count(),
            1,
            "{token}"
        );
    }
}
