//! Standalone project analysis defers object bundles to native source authority.
//! It preserves expression binding without counterfeit fields or lexical labels;
//! service reconciliation separately retains the complete native bundles.

use super::*;
use rootlight_ir::{ContainerRef, EntityRecord, NormalizedIrDocument, RelationEndpoint};

const SOURCE: &str = "const sourceValue = 1;\nexport const object = { token: sourceValue, 'quoted-key': sourceValue, 4: sourceValue, nested: { inner: sourceValue } };\nexport const bare = token;\n";

fn native(fixture: &ProjectFixture) -> rootlight_adapter_sdk::AnalysisOutput {
    let parser = Arc::new(real_parser());
    let frontend = TreeSitterAnalyzer::new(
        parser,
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
        &frontend,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap()
}

fn own_definition<'a>(
    document: &'a NormalizedIrDocument,
    entity: &EntityRecord,
) -> &'a rootlight_ir::OccurrenceRecord {
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        definitions.len(),
        1,
        "one source-owned Definition for {}",
        entity.display_name
    );
    assert_eq!(definitions[0].evidence.source, entity.evidence.source);
    definitions[0]
}

fn fields(document: &NormalizedIrDocument) -> Vec<&EntityRecord> {
    let mut fields = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Field)
        .collect::<Vec<_>>();
    fields.sort_by_key(|field| field.evidence.source.as_ref().unwrap().span());
    fields
}

fn assert_field(document: &NormalizedIrDocument, field: &EntityRecord) {
    let Some(ContainerRef::Entity(parent)) = field.container else {
        panic!("object field owns an exact source shape")
    };
    let shape = document
        .entities
        .iter()
        .find(|entity| entity.id == parent)
        .unwrap();
    assert_eq!(shape.kind, EntityKind::Struct);
    assert_eq!(shape.canonical_name, "<object-literal>");
    assert_eq!(shape.flags, [EntityFlag::Synthetic]);
    assert_eq!(
        shape.container,
        Some(ContainerRef::File(
            field.evidence.source.as_ref().unwrap().span().file()
        ))
    );
    let definition = own_definition(document, field);
    assert_eq!(definition.enclosing, Some(shape.id));
    assert_eq!(
        own_definition(document, shape).syntax_kind,
        "typescript.source_object_shape.definition"
    );
    let contains = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(parent)
                && edge.object == RelationEndpoint::Entity(field.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(contains.len(), 1);
    assert_eq!(contains[0].evidence.source, field.evidence.source);
}

fn excludes_native_bundle(project: &NormalizedIrDocument, structural: &NormalizedIrDocument) {
    assert!(fields(project).is_empty());
    assert!(!project.entities.iter().any(|entity| {
        entity.kind == EntityKind::Struct && entity.canonical_name == "<object-literal>"
    }));
    assert!(!project.occurrences.iter().any(|site| {
        site.syntax_kind
            .starts_with("typescript.source_object_shape.")
            || site
                .syntax_kind
                .starts_with("typescript.source_object_field.")
            || site
                .syntax_kind
                .starts_with("typescript.source_object_shorthand_field.")
            || site
                .syntax_kind
                .starts_with("typescript.source_object_computed_field.")
            || site
                .syntax_kind
                .starts_with("typescript.source_object_computed_literal_field.")
    }));
    let native_ids = structural
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Field || entity.canonical_name == "<object-literal>"
        })
        .map(|entity| entity.id)
        .collect::<BTreeSet<_>>();
    for field in fields(structural) {
        let definition = own_definition(structural, field);
        let name = &definition.source;
        assert!(
            !project
                .occurrences
                .iter()
                .any(|site| { site.role == OccurrenceRole::Definition && site.source == *name })
        );
        let reads = project
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.source == *name)
            .collect::<Vec<_>>();
        if definition.syntax_kind == "typescript.source_object_shorthand_field.definition" {
            assert_eq!(reads.len(), 1);
            assert!(
                !reads[0]
                    .enclosing
                    .is_some_and(|id| native_ids.contains(&id))
            );
        } else {
            assert!(reads.is_empty());
        }
    }
    assert!(!project.occurrences.iter().any(|site| match &site.target {
        OccurrenceTarget::Resolved { symbol } => native_ids.contains(symbol),
        OccurrenceTarget::Candidates { symbols, .. } =>
            symbols.iter().any(|id| native_ids.contains(id)),
        _ => false,
    }));
}

#[test]
fn project_excludes_native_object_fields_without_binding_bare_property_names() {
    for path in ["src/object-fields.ts", "src/object-fields.tsx"] {
        let fixture = ProjectFixture::new([path], [SOURCE], SemanticProjectLanguage::TypeScript);
        let project = analyze_with_real_parser(&fixture);
        let structural = native(&fixture);
        let document = project.document();
        let written = fields(structural.document());
        assert_eq!(written.len(), 5);
        assert_eq!(
            structural
                .document()
                .entities
                .iter()
                .filter(|e| e.canonical_name == "<object-literal>")
                .count(),
            2
        );
        for field in written {
            assert_field(structural.document(), field);
        }
        excludes_native_bundle(document, structural.document());
        let value = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Variable && entity.canonical_name == "sourceValue"
            })
            .unwrap();
        let reads = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.syntactic_text_hash == content_hash(b"sourceValue")
            })
            .collect::<Vec<_>>();
        assert_eq!(reads.len(), 4);
        assert!(
            reads
                .iter()
                .all(|site| site.target == (OccurrenceTarget::Resolved { symbol: value.id }))
        );
        let bare_start = SOURCE.rfind("token;").unwrap();
        let bare = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span()
                        == span(fixture.snapshots[0].file(), bare_start, bare_start + 5)
            })
            .unwrap();
        assert!(matches!(bare.target, OccurrenceTarget::Unresolved { .. }));
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(bare.id))
        );
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls)
        );
    }
}

#[test]
fn duplicate_native_pairs_stay_out_of_project_candidates_across_value_edits() {
    let mut epochs = Vec::new();
    for source in [
        "export const object = { same: 1, same: 2 }; export const peer = { same: 3 }; const bare = same;",
        "// prefix\nexport const object = { same: 1 /* first */, same: 2 }; export const peer = { same: 3 }; const bare = same;",
    ] {
        let fixture = ProjectFixture::new(
            ["src/duplicates.ts"],
            [source],
            SemanticProjectLanguage::TypeScript,
        );
        let project = analyze_with_real_parser(&fixture);
        let structural = native(&fixture);
        let written = fields(structural.document());
        assert_eq!(written.len(), 3);
        assert_eq!(
            written
                .iter()
                .map(|field| field.id)
                .collect::<BTreeSet<_>>()
                .len(),
            3
        );
        for field in &written {
            assert_field(structural.document(), field);
        }
        excludes_native_bundle(project.document(), structural.document());
        let bare_start = source.rfind("same;").unwrap();
        let bare = project
            .document()
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span()
                        == span(fixture.snapshots[0].file(), bare_start, bare_start + 4)
            })
            .unwrap();
        assert!(matches!(bare.target, OccurrenceTarget::Unresolved { .. }));
        epochs.push(written.iter().map(|field| field.id).collect::<Vec<_>>());
    }
    assert_eq!(epochs[0], epochs[1]);
}

#[test]
fn project_preserves_member_evaluation_and_methods_while_native_owns_field_gaps() {
    let source = "const peer = {}, key = 1, shorthand = 2; export const object = { good: 1, '': 2, [key]: 3, shorthand, ...peer, render(value) { return value } }; const bare = good;";
    let fixture = ProjectFixture::new(
        ["src/refusal.ts"],
        [source],
        SemanticProjectLanguage::TypeScript,
    );
    let project = analyze_with_real_parser(&fixture);
    let structural = native(&fixture);
    let written = fields(structural.document());
    assert_eq!(written.len(), 3);
    for (field, name) in written
        .iter()
        .zip(["good", "<computed-property>", "shorthand"])
    {
        assert_eq!(field.canonical_name, name);
        assert_field(structural.document(), field);
    }
    excludes_native_bundle(project.document(), structural.document());
    let computed_start = source.find("[key]: 3").unwrap();
    let computed_full = span(
        fixture.snapshots[0].file(),
        computed_start,
        computed_start + "[key]: 3".len(),
    );
    assert!(structural.document().skipped_regions.iter().any(|gap| {
        gap.domain == FactDomain::Relations
            && gap.detail == "typescript-computed-key-identity-unavailable"
            && gap.source.span() == computed_full
    }));
    {
        let member = "'': 2";
        let start = source.find(member).unwrap();
        let full = span(
            fixture.snapshots[0].file(),
            start,
            start + member.trim_end_matches(',').len(),
        );
        assert!(
            structural
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.detail == "typescript-object-member-structure-unavailable"
                    && gap.source.span() == full),
            "{member}"
        );
    }
    let spread_start = source.find("...peer").unwrap();
    let spread_full = span(
        fixture.snapshots[0].file(),
        spread_start,
        spread_start + "...peer".len(),
    );
    let spread_envelopes = structural
        .document()
        .extensions
        .iter()
        .filter(|row| {
            row.namespace == rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
                && row
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span() == spread_full)
        })
        .collect::<Vec<_>>();
    assert_eq!(spread_envelopes.len(), 1);
    let spread =
        rootlight_ir::decode_typescript_object_spread_envelope(spread_envelopes[0]).unwrap();
    assert_eq!(
        spread.properties,
        rootlight_ir::TypeScriptObjectSpreadProperties::Unexpanded
    );
    assert_eq!(
        spread.operand,
        span(
            fixture.snapshots[0].file(),
            spread_start + 3,
            spread_start + "...peer".len()
        )
    );
    assert!(!structural.document().skipped_regions.iter().any(|gap| {
        gap.detail == "typescript-object-member-structure-unavailable"
            && gap.source.span() == spread_full
    }));
    for (name, start) in [
        ("key", source.find("[key]").unwrap() + 1),
        ("shorthand", source.rfind("shorthand,").unwrap()),
        ("peer", source.find("...peer").unwrap() + 3),
    ] {
        let variable = project
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == name)
            .unwrap();
        let reference = project
            .document()
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span()
                        == span(fixture.snapshots[0].file(), start, start + name.len())
            })
            .unwrap();
        assert_eq!(
            reference.target,
            OccurrenceTarget::Resolved {
                symbol: variable.id
            }
        );
    }
    let bare_start = source.rfind("good;").unwrap();
    let bare = project
        .document()
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span()
                    == span(fixture.snapshots[0].file(), bare_start, bare_start + 4)
        })
        .unwrap();
    assert!(matches!(bare.target, OccurrenceTarget::Unresolved { .. }));
    let method = project
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "render")
        .unwrap();
    let original = structural
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "render")
        .unwrap();
    assert_eq!(method.id, original.id);
    assert_eq!(method.container, original.container);
    let parameter = project
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Parameter && entity.canonical_name == "value")
        .unwrap();
    assert_eq!(parameter.container, Some(ContainerRef::Entity(method.id)));
    let body_start = source.find("return value").unwrap() + "return ".len();
    let body = project
        .document()
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span()
                    == span(fixture.snapshots[0].file(), body_start, body_start + 5)
        })
        .unwrap();
    assert_eq!(body.enclosing, Some(method.id));
    assert_eq!(
        body.target,
        OccurrenceTarget::Resolved {
            symbol: parameter.id
        }
    );
}
