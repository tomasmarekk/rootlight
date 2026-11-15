//! Source-constant object keys remain native authority during project analysis.
//! Literal key refinement must preserve neighboring computed evaluation records.

use super::*;

#[test]
fn literal_key_profiles_never_fabricate_project_fields_or_erase_other_key_reads() {
    let text = "const value=1, key='x'; export const object={ ['--theme-color' as any]: value, [(('escaped\\u002dkey' as string))]: value, [key]: value, run(key) { return { [key]: value }; } };";
    for path in ["src/literal-keys.ts", "src/literal-keys.tsx"] {
        let fixture = ProjectFixture::new([path], [text], SemanticProjectLanguage::TypeScript);
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        assert!(
            !document
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    || entity.canonical_name == "<object-literal>")
        );
        assert!(
            !document
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition
                    && site.syntax_kind.starts_with("typescript.source_object_"))
        );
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
        let reads = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.syntactic_text_hash == content_hash(b"value")
            })
            .collect::<Vec<_>>();
        assert_eq!(reads.len(), 4);
        assert!(reads.iter().all(|site| site.target
            == OccurrenceTarget::Resolved {
                symbol: variable("value")
            }));
        let key_sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.syntactic_text_hash == content_hash(b"key")
            })
            .collect::<Vec<_>>();
        assert_eq!(key_sites.len(), 2);
        let nested = text.rfind("[key]").unwrap() + 1;
        for site in key_sites {
            if site.source.span() == span(fixture.snapshots[0].file(), nested, nested + 3) {
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Resolved {
                        symbol: parameter.id
                    }
                );
                assert_eq!(site.enclosing, Some(method.id));
            } else {
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Resolved {
                        symbol: variable("key")
                    }
                );
            }
        }
    }
}

#[test]
fn nonliteral_operators_calls_and_interpolation_keep_project_evaluation_sites() {
    let text = "const value=1, key='x'; const object={ [key+'suffix']: value, [choose(key)]: value, [`prefix${key}`]: value };";
    let fixture = ProjectFixture::new(
        ["src/evaluated.ts"],
        [text],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field)
    );
    let key = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "key")
        .unwrap();
    let key_reads = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.syntactic_text_hash == content_hash(b"key")
        })
        .collect::<Vec<_>>();
    assert_eq!(key_reads.len(), 3);
    assert!(
        key_reads
            .iter()
            .all(|site| site.target == OccurrenceTarget::Resolved { symbol: key.id })
    );
    let call = text.find("choose(key)").unwrap();
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite
                && site.source.span() == span(fixture.snapshots[0].file(), call, call + 6))
            .count(),
        1
    );
}
