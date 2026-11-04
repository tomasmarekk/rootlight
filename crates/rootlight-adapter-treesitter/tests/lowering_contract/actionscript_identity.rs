//! Parser-independent ActionScript facts retain exact source-owned file identity.
//! Unsupported structure remains explicit in each affected coverage domain.

use super::*;
use rootlight_ir::{EntityKind, FactDomain, SkippedRegionReason};

#[test]
fn actionscript_file_module_uses_its_own_source_path_and_generation() {
    const TEXT: &str = "package api {}\n";
    const PATH: &str = "src/written.as";
    let (_directory, snapshot, source) =
        source_fixture_for(TEXT, PATH, b"actionscript-file-module");
    let facts = vec![
        SyntaxFact::new(
            1,
            None,
            SyntaxFactKind::Root,
            source.span(),
            0,
            label("actionscript.file.root"),
        ),
        SyntaxFact::new(
            2,
            Some(1),
            SyntaxFactKind::Module,
            source.span(),
            1,
            label("actionscript.file.module"),
        ),
    ];
    let output = analyze_custom(
        &snapshot,
        &source,
        LanguageId::new("actionscript").unwrap(),
        &limits(IrLimits::default()),
        facts,
    )
    .unwrap();
    let document = output.document();
    assert_eq!(document.entities.len(), 1);
    let module = &document.entities[0];
    assert_eq!(module.kind, EntityKind::Module);
    assert_eq!(module.language, "actionscript");
    assert_eq!(module.canonical_name, PATH);
    assert_eq!(module.evidence.source.as_ref(), Some(&source));
    assert!(document.occurrences.is_empty());
    assert_eq!(document.relations.len(), 1);
    let containment = &document.relations[0];
    assert_eq!(containment.predicate, RelationPredicate::Contains);
    assert_eq!(
        containment.subject,
        rootlight_ir::RelationEndpoint::File(source.span().file())
    );
    assert_eq!(
        containment.object,
        rootlight_ir::RelationEndpoint::Entity(module.id)
    );
    assert_eq!(containment.evidence.source.as_ref(), Some(&source));
    assert_eq!(containment.provenance, module.provenance);
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Entities
                && gap.detail
                    == "actionscript-fields-parameters-and-general-declarations-unavailable")
    );
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Occurrences
                && gap.detail
                    == "actionscript-general-expression-type-and-use-occurrences-unavailable")
    );
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Relations
                && gap.detail
                    == "actionscript-project-import-type-value-and-call-bindings-unavailable")
    );
}

#[test]
fn actionscript_invalid_native_structure_keeps_scoped_gaps_without_fabricating_entities() {
    const TEXT: &str = "class Written;\n";
    let (_directory, snapshot, source) =
        source_fixture_for(TEXT, "src/written.as", b"actionscript-native-unavailable");
    for syntax in ["invalid_file", "unmodeled_structure", "unmodeled_binding"] {
        let facts = vec![
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Root,
                source.span(),
                0,
                label("actionscript.file.root"),
            ),
            SyntaxFact::new(
                2,
                Some(1),
                SyntaxFactKind::Signature,
                source.span(),
                1,
                label(&format!("actionscript.{syntax}.signature")),
            ),
        ];
        let output = analyze_custom(
            &snapshot,
            &source,
            LanguageId::new("actionscript").unwrap(),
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
            let regions: Vec<_> = document
                .skipped_regions
                .iter()
                .filter(|gap| gap.domain == domain)
                .collect();
            assert_eq!(regions.len(), 1, "{syntax}: {domain:?}");
            assert_eq!(regions[0].reason, SkippedRegionReason::UnsupportedConstruct);
            assert_eq!(regions[0].source, source);
        }
    }
}

#[test]
fn actionscript_same_named_accessors_require_exact_language_owned_written_scopes() {
    const TEXT: &str =
        "class Owner { function get value():String {} function set value(next:String):void {} }";
    let (_directory, snapshot, source) =
        source_fixture_for(TEXT, "src/Owner.as", b"actionscript-accessor-source-scopes");
    let span = |start: usize, end: usize| {
        SourceSpan::new(
            source.span().file(),
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
        .unwrap()
    };
    let getter_start = TEXT.find("function get").unwrap();
    let getter_end = TEXT.find("{}").unwrap() + 2;
    let setter_start = TEXT.find("function set").unwrap();
    let setter_end = TEXT.rfind("{}").unwrap() + 2;
    let getter_name = TEXT.find("value").unwrap();
    let setter_name = TEXT.rfind("value").unwrap();
    for (language, method_scope, admitted) in [
        ("actionscript", "actionscript.method.scope", true),
        ("actionscript", "actionscript.unknown.scope", false),
        ("python", "actionscript.method.scope", false),
    ] {
        let facts = vec![
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Root,
                source.span(),
                0,
                label("actionscript.file.root"),
            ),
            SyntaxFact::new(
                2,
                Some(1),
                SyntaxFactKind::Module,
                source.span(),
                1,
                label("actionscript.file.module"),
            ),
            SyntaxFact::new(
                3,
                Some(2),
                SyntaxFactKind::Scope,
                source.span(),
                2,
                label("actionscript.class.scope"),
            ),
            SyntaxFact::new(
                4,
                Some(3),
                SyntaxFactKind::Declaration,
                source.span(),
                3,
                label("actionscript.class.declaration"),
            ),
            SyntaxFact::new(
                5,
                Some(4),
                SyntaxFactKind::Occurrence,
                span(6, 11),
                4,
                label("actionscript.name.definition"),
            ),
            SyntaxFact::new(
                6,
                Some(4),
                SyntaxFactKind::Scope,
                span(getter_start, getter_end),
                4,
                label(method_scope),
            ),
            SyntaxFact::new(
                7,
                Some(6),
                SyntaxFactKind::Declaration,
                span(getter_start, getter_end),
                5,
                label("actionscript.method.declaration"),
            ),
            SyntaxFact::new(
                8,
                Some(7),
                SyntaxFactKind::Occurrence,
                span(getter_name, getter_name + 5),
                6,
                label("actionscript.name.definition"),
            ),
            SyntaxFact::new(
                9,
                Some(4),
                SyntaxFactKind::Scope,
                span(setter_start, setter_end),
                4,
                label(method_scope),
            ),
            SyntaxFact::new(
                10,
                Some(9),
                SyntaxFactKind::Declaration,
                span(setter_start, setter_end),
                5,
                label("actionscript.method.declaration"),
            ),
            SyntaxFact::new(
                11,
                Some(10),
                SyntaxFactKind::Occurrence,
                span(setter_name, setter_name + 5),
                6,
                label("actionscript.name.definition"),
            ),
        ];
        let output = analyze_custom(
            &snapshot,
            &source,
            LanguageId::new(language).unwrap(),
            &limits(IrLimits::default()),
            facts,
        )
        .unwrap();
        let document = output.document();
        let methods: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Method)
            .collect();
        if !admitted {
            assert!(methods.is_empty(), "{language}: {method_scope}");
            continue;
        }
        assert_eq!(methods.len(), 2);
        assert_ne!(methods[0].id, methods[1].id);
        let class = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class)
            .unwrap();
        for method in methods {
            assert_eq!(method.canonical_name, "value");
            assert_eq!(
                method.container,
                Some(rootlight_ir::ContainerRef::Entity(class.id))
            );
            assert_eq!(
                method.evidence.source.as_ref().unwrap().content_hash(),
                source.content_hash()
            );
            assert_eq!(
                method.evidence.source.as_ref().unwrap().generation(),
                source.generation()
            );
            assert_eq!(method.provenance, class.provenance);
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == rootlight_ir::OccurrenceRole::Definition
                        && site.target
                            == rootlight_ir::OccurrenceTarget::Resolved { symbol: method.id }
                })
                .collect();
            assert_eq!(sites.len(), 1);
            let site = sites[0];
            assert_eq!(site.source.content_hash(), source.content_hash());
            assert_eq!(site.source.generation(), source.generation());
            assert_eq!(site.source.repository(), source.repository());
            assert_eq!(site.source.span().file(), source.span().file());
            assert!(
                matches!(usize::try_from(site.source.span().start_byte()).unwrap(), start if start == getter_name || start == setter_name)
            );
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|relation| relation.predicate == RelationPredicate::Contains
                        && relation.subject == rootlight_ir::RelationEndpoint::Entity(class.id)
                        && relation.object == rootlight_ir::RelationEndpoint::Entity(method.id))
                    .count(),
                1
            );
        }
    }
}
