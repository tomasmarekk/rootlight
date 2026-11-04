//! Parser-independent Hack facts retain explicit modules and honest gap domains.
//! Unknown Hack labels never inherit a generic declaration substring identity.

use super::*;
use rootlight_ir::{EntityKind, FactDomain};

#[test]
fn hack_file_module_keeps_its_language_source_path_and_missing_semantic_domains() {
    const TEXT: &str = "namespace Written;\n";
    const PATH: &str = "src/written.hack";
    let (_directory, snapshot, source) = source_fixture_for(TEXT, PATH, b"hack-file-module");
    let facts = vec![
        SyntaxFact::new(
            1,
            None,
            SyntaxFactKind::Root,
            source.span(),
            0,
            label("hack.file.root"),
        ),
        SyntaxFact::new(
            2,
            Some(1),
            SyntaxFactKind::Module,
            source.span(),
            1,
            label("hack.file.module"),
        ),
    ];
    let output = analyze_custom(
        &snapshot,
        &source,
        LanguageId::new("hack").unwrap(),
        &limits(IrLimits::default()),
        facts,
    )
    .unwrap();
    let document = output.document();
    assert_eq!(document.entities.len(), 1);
    assert_eq!(document.entities[0].language, "hack");
    assert_eq!(document.entities[0].canonical_name, PATH);
    assert_eq!(document.entities[0].kind, EntityKind::Module);
    assert_eq!(document.entities[0].evidence.source.as_ref(), Some(&source));
    assert!(document.occurrences.is_empty());
    assert_eq!(document.relations.len(), 1);
    assert_eq!(document.relations[0].predicate, RelationPredicate::Contains);
    for domain in [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ] {
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == domain)
        );
    }
}

#[test]
fn invalid_native_hack_source_has_no_fabricated_modules_or_declarations() {
    const TEXT: &str = "class Broken {";
    let (_directory, snapshot, source) =
        source_fixture_for(TEXT, "src/broken.hack", b"hack-invalid-native-structure");
    let facts = vec![
        SyntaxFact::new(
            1,
            None,
            SyntaxFactKind::Root,
            source.span(),
            0,
            label("hack.file.root"),
        ),
        SyntaxFact::new(
            2,
            Some(1),
            SyntaxFactKind::Signature,
            source.span(),
            1,
            label("hack.invalid_file.signature"),
        ),
    ];
    let output = analyze_custom(
        &snapshot,
        &source,
        LanguageId::new("hack").unwrap(),
        &limits(IrLimits::default()),
        facts,
    )
    .unwrap();
    let document = output.document();
    assert!(document.entities.is_empty());
    assert!(document.occurrences.is_empty());
    assert!(document.relations.is_empty());
    for domain in [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ] {
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == domain)
        );
    }
}
