//! A written Class field owns the properties immediately inside its object annotation.
//! The whole original proves the existing Class and outer Field before the missing sites.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, OccurrenceRecord};
use std::{
    collections::BTreeSet,
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

const ORIGINAL: &[u8] =
    include_bytes!("../fixtures/typescript_nested_class_properties/types/test/vue-test.ts");
const CLASS: (usize, usize) = (105, 2818);
const CLASS_NAME: (usize, usize) = (111, 115);
const CLASS_BODY: (usize, usize) = (128, 2818);
const OUTER: (usize, usize) = (484, 594);
const OUTER_NAME: (usize, usize) = (484, 489);
const ANNOTATION: (usize, usize) = (490, 594);
const BODY: (usize, usize) = (492, 594);

struct Property {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
}
const PROPERTIES: &[Property] = &[
    Property {
        name: "vue",
        name_span: (499, 502),
        full: (499, 507),
        text: "vue: Vue",
    },
    Property {
        name: "element",
        name_span: (513, 520),
        full: (513, 538),
        text: "element: HTMLInputElement",
    },
    Property {
        name: "vues",
        name_span: (544, 548),
        full: (544, 555),
        text: "vues: Vue[]",
    },
    Property {
        name: "elements",
        name_span: (561, 569),
        full: (561, 589),
        text: "elements: HTMLInputElement[]",
    },
];

fn case() -> LanguageCase {
    LanguageCase {
        path: "types/test/vue-test.ts",
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn span(fixture: &Fixture, range: (usize, usize)) -> SourceSpan {
    SourceSpan::new(
        fixture.source.span().file(),
        u64::try_from(range.0).unwrap(),
        u64::try_from(range.1).unwrap(),
    )
    .unwrap()
}

fn source(actual: &SourceRef, fixture: &Fixture, range: (usize, usize)) {
    assert_eq!(actual.span(), span(fixture, range));
    assert_eq!(actual.repository(), fixture.source.repository());
    assert_eq!(actual.generation(), fixture.source.generation());
    assert_eq!(actual.content_hash(), fixture.source.content_hash());
}

fn direct_tree() -> Tree {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        .unwrap();
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let mut callbacks = 0_usize;
    let mut progress = |_: &tree_sitter::ParseState| {
        callbacks += 1;
        if callbacks > 100_000 || cancellation.check().is_err() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let tree = parser
        .parse_with_options(
            &mut |offset, _| &ORIGINAL[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .expect("bounded independent native parse of the whole original");
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, ORIGINAL.len()));
    assert!(!root.has_error() && !root.is_missing() && !root.is_error());
    tree
}

fn node<'a>(tree: &'a Tree, range: (usize, usize), kind: &str) -> Node<'a> {
    let found = tree
        .root_node()
        .named_descendant_for_byte_range(range.0, range.1)
        .unwrap();
    assert_eq!((found.start_byte(), found.end_byte()), range);
    assert_eq!(found.kind(), kind);
    assert!(!found.has_error() && !found.is_missing() && !found.is_error());
    found
}

fn frame(fixture: &Fixture) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case(), &budget);
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    let output = execute_analysis(
        &analyzer(&native, case()),
        &input,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    assert_eq!(
        parsed.report().coverage().status(),
        CoverageStatus::Complete
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(fixture.source.content_hash(), content_hash(ORIGINAL));
    assert_eq!(output.document().files.len(), 1);
    assert_eq!(output.document().files[0].path, case().path);
    assert_eq!(
        output.document().files[0].content_hash,
        fixture.source.content_hash()
    );
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    (parsed, output)
}

fn definition<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    name: &str,
    kind: EntityKind,
    name_range: (usize, usize),
    full: (usize, usize),
) -> (&'a OccurrenceRecord, &'a EntityRecord) {
    let sites = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span() == span(fixture, name_range)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        sites.len(),
        1,
        "one exact written {kind:?} Definition for {name}"
    );
    let site = sites[0];
    source(&site.source, fixture, name_range);
    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("written Definition resolves to its entity")
    };
    let entity = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.language, "typescript");
    assert_eq!(entity.canonical_name, name);
    source(entity.evidence.source.as_ref().unwrap(), fixture, full);
    (site, entity)
}

fn owned(
    fixture: &Fixture,
    output: &AnalysisOutput,
    site: &OccurrenceRecord,
    entity: &EntityRecord,
    parent: SymbolId,
    full: (usize, usize),
) {
    assert_eq!(entity.container, Some(ContainerRef::Entity(parent)));
    assert_eq!(site.enclosing, Some(parent));
    let edges = output
        .document()
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(parent)
                && edge.object == RelationEndpoint::Entity(entity.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1, "one direct source-owned Contains relation");
    source(edges[0].evidence.source.as_ref().unwrap(), fixture, full);
}

#[test]
fn original_class_field_owns_its_written_nested_properties() {
    assert_eq!(ORIGINAL.len(), 5_871);
    assert_eq!(
        ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
        285
    );
    assert_eq!(&ORIGINAL[CLASS_NAME.0..CLASS_NAME.1], b"Test");
    assert_eq!(&ORIGINAL[OUTER_NAME.0..OUTER_NAME.1], b"$refs");
    let tree = direct_tree();
    let class = node(&tree, CLASS, "class_declaration");
    let class_name = node(&tree, CLASS_NAME, "type_identifier");
    let class_body = node(&tree, CLASS_BODY, "class_body");
    let outer = node(&tree, OUTER, "public_field_definition");
    let outer_name = node(&tree, OUTER_NAME, "property_identifier");
    let annotation = node(&tree, ANNOTATION, "type_annotation");
    let body = node(&tree, BODY, "object_type");
    assert_eq!(class.parent(), Some(tree.root_node()));
    assert_eq!(class.child_by_field_name("name"), Some(class_name));
    assert_eq!(class.child_by_field_name("body"), Some(class_body));
    assert_eq!(class_body.parent(), Some(class));
    assert_eq!(outer.parent(), Some(class_body));
    assert_eq!(outer.child_by_field_name("name"), Some(outer_name));
    assert_eq!(outer.child_by_field_name("type"), Some(annotation));
    assert_eq!(annotation.parent(), Some(outer));
    assert_eq!(annotation.named_child_count(), 1);
    assert_eq!(annotation.named_child(0), Some(body));
    assert_eq!(body.parent(), Some(annotation));
    assert_eq!(body.child(0).unwrap().kind(), "{");
    let last = u32::try_from(body.child_count().checked_sub(1).unwrap()).unwrap();
    assert_eq!(body.child(last).unwrap().kind(), "}");
    for property in PROPERTIES {
        let written = node(&tree, property.full, "property_signature");
        let name = node(&tree, property.name_span, "property_identifier");
        assert_eq!(written.parent(), Some(body));
        assert_eq!(written.child_by_field_name("name"), Some(name));
        assert_eq!(&ORIGINAL[name.byte_range()], property.name.as_bytes());
        assert_eq!(&ORIGINAL[written.byte_range()], property.text.as_bytes());
    }

    let fixture = Fixture::new(case(), ORIGINAL);
    let (parsed, output) = frame(&fixture);
    let modules = output
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Module
                && entity.evidence.source.as_ref() == Some(&fixture.source)
        })
        .collect::<Vec<_>>();
    assert_eq!(modules.len(), 1, "one exact whole-file Module");
    let module = modules[0].id;
    let classes = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.class.declaration"
                && fact.span() == span(&fixture, CLASS)
        })
        .collect::<Vec<_>>();
    assert_eq!(classes.len(), 1, "existing exact native Class declaration");
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.type_identifier.definition"
                && fact.span() == span(&fixture, CLASS_NAME)
                && fact.parent() == Some(classes[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names.len(),
        1,
        "existing exact native Class name Definition"
    );
    let (site, class_entity) = definition(
        &fixture,
        &output,
        "Test",
        EntityKind::Class,
        CLASS_NAME,
        CLASS,
    );
    assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
    source(site.evidence.source.as_ref().unwrap(), &fixture, CLASS);
    owned(&fixture, &output, site, class_entity, module, CLASS);

    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(&fixture, OUTER)
                && fact.parent() == Some(classes[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        declarations.len(),
        1,
        "existing exact outer Field with actual native Class parent"
    );
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.property_identifier.definition"
                && fact.span() == span(&fixture, OUTER_NAME)
                && fact.parent() == Some(declarations[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 1, "existing exact outer Field name Definition");
    let (site, outer_entity) = definition(
        &fixture,
        &output,
        "$refs",
        EntityKind::Field,
        OUTER_NAME,
        OUTER,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    source(site.evidence.source.as_ref().unwrap(), &fixture, OUTER);
    owned(
        &fixture,
        &output,
        site,
        outer_entity,
        class_entity.id,
        OUTER,
    );

    // Existing Class and outer Field ownership must precede the missing inner family.
    let mut identities = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for property in PROPERTIES {
        let (site, field) = definition(
            &fixture,
            &output,
            property.name,
            EntityKind::Field,
            property.name_span,
            property.full,
        );
        source(
            site.evidence.source.as_ref().unwrap(),
            &fixture,
            property.full,
        );
        owned(
            &fixture,
            &output,
            site,
            field,
            outer_entity.id,
            property.full,
        );
        assert!(
            identities.insert(field.id),
            "each outer/name group retains its own Field identity"
        );
        assert!(
            definitions.insert(site.id),
            "each written inner Definition has a distinct FactId"
        );
        let native = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span() == span(&fixture, property.full)
                    && fact.parent() == Some(declarations[0].local_id())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            native.len(),
            1,
            "inner Field has its actual outer Field as direct native parent"
        );
        let names = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str() == site.syntax_kind
                    && fact.span() == span(&fixture, property.name_span)
                    && fact.parent() == Some(native[0].local_id())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            names.len(),
            1,
            "inner name Definition preserves its native parent and lowered syntax"
        );
    }
    assert_eq!(identities.len(), 4);
    assert_eq!(definitions.len(), 4);
    assert!(!identities.contains(&outer_entity.id));
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && entity.container == Some(ContainerRef::Entity(outer_entity.id))
            })
            .count(),
        4
    );
}

struct WrittenClassField<'a> {
    class_name: &'a str,
    class_text: &'a str,
    outer_name: &'a str,
    outer_text: &'a str,
    name: &'a str,
    property_text: &'a str,
}

fn control_case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn written_range(text: &str, fragment: &str) -> (usize, usize) {
    assert_eq!(
        text.matches(fragment).count(),
        1,
        "unique authored control fragment"
    );
    let start = text.find(fragment).unwrap();
    (start, start + fragment.len())
}

fn physical_range(text: &str, range: (usize, usize), utf16: bool) -> (usize, usize) {
    if utf16 {
        (
            2 + text[..range.0].encode_utf16().count() * 2,
            2 + text[..range.1].encode_utf16().count() * 2,
        )
    } else {
        range
    }
}

fn control_request<'a>(
    fixture: &'a Fixture,
    selected: LanguageCase,
    encoding: EncodingId,
    budget: &'a AnalysisLimits,
) -> AnalysisRequest<'a> {
    AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(selected),
        encoding,
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        budget,
    )
    .unwrap()
    .with_generated_status(false)
}

fn control_frame(fixture: &Fixture, selected: LanguageCase) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let budget = limits();
    let input = control_request(fixture, selected, EncodingId::utf8(), &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, selected),
        &input,
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    (parsed, output)
}

fn control_tree(text: &str, tsx: bool) -> Tree {
    assert!(text.len() <= 16 * 1024);
    let mut parser = Parser::new();
    let language = if tsx {
        tree_sitter_typescript::LANGUAGE_TSX
    } else {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT
    };
    parser.set_language(&language.into()).unwrap();
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let mut callbacks = 0_usize;
    let mut progress = |_: &tree_sitter::ParseState| {
        callbacks += 1;
        if callbacks > 100_000 || cancellation.check().is_err() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let tree = parser
        .parse_with_options(
            &mut |offset, _| &text.as_bytes()[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .unwrap();
    cancellation.check().unwrap();
    assert_eq!(
        (tree.root_node().start_byte(), tree.root_node().end_byte()),
        (0, text.len())
    );
    tree
}

fn control_field(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    expected: &WrittenClassField<'_>,
    utf16: bool,
) -> SymbolId {
    let full = written_range(text, expected.class_text);
    let start = full.0 + expected.class_text.find(expected.class_name).unwrap();
    let (_, class) = definition(
        fixture,
        output,
        expected.class_name,
        EntityKind::Class,
        physical_range(text, (start, start + expected.class_name.len()), utf16),
        physical_range(text, full, utf16),
    );
    let outer = written_range(text, expected.outer_text);
    let start = outer.0 + expected.outer_text.find(expected.outer_name).unwrap();
    let outer_full = physical_range(text, outer, utf16);
    let (site, owner) = definition(
        fixture,
        output,
        expected.outer_name,
        EntityKind::Field,
        physical_range(text, (start, start + expected.outer_name.len()), utf16),
        outer_full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    owned(fixture, output, site, owner, class.id, outer_full);
    let property = written_range(text, expected.property_text);
    let start = property.0 + expected.property_text.find(expected.name).unwrap();
    let full = physical_range(text, property, utf16);
    let name = physical_range(text, (start, start + expected.name.len()), utf16);
    let (site, field) = definition(
        fixture,
        output,
        expected.name,
        EntityKind::Field,
        name,
        full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.class_field.property_identifier.definition"
    );
    owned(fixture, output, site, field, owner.id, full);
    let parents = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(fixture, outer_full)
        })
        .collect::<Vec<_>>();
    assert_eq!(parents.len(), 1);
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(fixture, full)
                && fact.parent() == Some(parents[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(declarations.len(), 1);
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == site.syntax_kind
                && fact.span() == span(fixture, name)
                && fact.parent() == Some(declarations[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 1);
    field.id
}

#[test]
fn nested_class_fields_keep_distinct_direct_owners() {
    let first =
        "class First<T> { readonly left!: { readonly value?: T }\nright!: { value: number } }";
    let second = "class Second { left!: { value: string } }";
    let derived = "class Derived extends Second {}";
    let kept = "interface Kept { holder: { retained: boolean } }";
    let fields = [
        WrittenClassField {
            class_name: "First",
            class_text: first,
            outer_name: "left",
            outer_text: "readonly left!: { readonly value?: T }",
            name: "value",
            property_text: "readonly value?: T",
        },
        WrittenClassField {
            class_name: "First",
            class_text: first,
            outer_name: "right",
            outer_text: "right!: { value: number }",
            name: "value",
            property_text: "value: number",
        },
        WrittenClassField {
            class_name: "Second",
            class_text: second,
            outer_name: "left",
            outer_text: "left!: { value: string }",
            name: "value",
            property_text: "value: string",
        },
    ];
    for path in ["src/nested-class-fields.ts", "src/nested-class-fields.tsx"] {
        let selected = control_case(path);
        let text = format!("export {first}\n{second}\n{derived}\n{kept}\n");
        let tree = control_tree(&text, path.ends_with(".tsx"));
        assert!(!tree.root_node().has_error());
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let ids = fields
            .iter()
            .map(|field| control_field(&fixture, &parsed, &output, &text, field, false))
            .collect::<Vec<_>>();
        assert_eq!(
            ids.iter().copied().collect::<BTreeSet<_>>().len(),
            3,
            "same inner spelling under different actual Class/Field owners stays distinct"
        );
        for field in &fields {
            let inner = node(
                &tree,
                written_range(&text, field.property_text),
                "property_signature",
            );
            let body = inner.parent().unwrap();
            assert_eq!(body.kind(), "object_type");
            let annotation = body.parent().unwrap();
            assert_eq!(annotation.kind(), "type_annotation");
            let outer = annotation.parent().unwrap();
            assert_eq!(outer.kind(), "public_field_definition");
            assert_eq!(outer.child_by_field_name("type"), Some(annotation));
            assert_eq!(outer.parent().unwrap().kind(), "class_body");
            let range = (body.start_byte(), body.end_byte());
            assert!(
                !parsed
                    .facts()
                    .iter()
                    .any(|fact| fact.kind() == SyntaxFactKind::Scope
                        && fact.span() == span(&fixture, range))
            );
            assert!(
                !output.document().entities.iter().any(|entity| entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span() == span(&fixture, range))),
                "no anonymous object entity is invented"
            );
        }
        let (_, child_class) = definition(
            &fixture,
            &output,
            "Derived",
            EntityKind::Class,
            written_range(&text, "Derived"),
            written_range(&text, derived),
        );
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity.container == Some(ContainerRef::Entity(child_class.id))),
            "inherited fields are not copied into the derived Class"
        );

        let (_, interface) = definition(
            &fixture,
            &output,
            "Kept",
            EntityKind::Interface,
            written_range(&text, "Kept"),
            written_range(&text, kept),
        );
        let (site, outer) = definition(
            &fixture,
            &output,
            "holder",
            EntityKind::Field,
            written_range(&text, "holder"),
            written_range(&text, "holder: { retained: boolean }"),
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.property_identifier.definition"
        );
        owned(
            &fixture,
            &output,
            site,
            outer,
            interface.id,
            written_range(&text, "holder: { retained: boolean }"),
        );
        let (site, field) = definition(
            &fixture,
            &output,
            "retained",
            EntityKind::Field,
            written_range(&text, "retained"),
            written_range(&text, "retained: boolean"),
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.interface_field.property_identifier.definition"
        );
        owned(
            &fixture,
            &output,
            site,
            field,
            outer.id,
            written_range(&text, "retained: boolean"),
        );

        let changed_first = first.replace("value: number", "value: boolean");
        let changed_text = format!("// \u{394}\u{1f642}\nexport {changed_first}\n{second}\n");
        let changed = Fixture::new(selected, changed_text.as_bytes());
        let (parsed, output) = control_frame(&changed, selected);
        for (index, field) in fields.iter().enumerate() {
            let changed_field = WrittenClassField {
                class_text: if field.class_name == "First" {
                    &changed_first
                } else {
                    second
                },
                outer_text: if field.outer_name == "right" {
                    "right!: { value: boolean }"
                } else {
                    field.outer_text
                },
                property_text: if field.outer_name == "right" {
                    "value: boolean"
                } else {
                    field.property_text
                },
                ..*field
            };
            assert_eq!(
                control_field(
                    &changed,
                    &parsed,
                    &output,
                    &changed_text,
                    &changed_field,
                    false
                ),
                ids[index],
                "source offsets and field types do not enter nested Field IDs"
            );
        }
    }
}

fn refused_class_annotation_controls() {
    let healthy = "class Healthy { safe!: { retained: boolean } }";
    for (refused, recovery, opaque_members) in [
        ("class Wrong { box!: Array<{ hidden: string }> }", false, 1),
        ("class Wrong { box!: ({ hidden: string }) }", false, 0),
        ("class Wrong { box!: { hidden: string } | null }", false, 1),
        (
            "class Wrong { box!: { hidden: string } & Healthy }",
            false,
            1,
        ),
        (
            "class Wrong { box!: { deeper: { hidden: string } } }",
            false,
            1,
        ),
        (
            "const value = class { box!: { hidden: string } };",
            false,
            1,
        ),
        (
            "const value = class Named { box!: { hidden: string } };",
            false,
            1,
        ),
        (
            "abstract class Wrong { box!: { hidden: string } }",
            false,
            1,
        ),
        (
            "declare const key: unique symbol; class Wrong { [key]!: { hidden: string } }",
            false,
            0,
        ),
        ("class Wrong { 'box'!: { hidden: string } }", false, 0),
        ("class Wrong { box!: { hidden: ; } }", true, 0),
    ] {
        let text = format!("{healthy}\n{refused}\n");
        let tree = control_tree(&text, false);
        assert_eq!(tree.root_node().has_error(), recovery, "{refused}");
        if !recovery {
            assert_eq!(
                node(
                    &tree,
                    written_range(&text, "hidden: string"),
                    "property_signature"
                )
                .child_by_field_name("name")
                .unwrap()
                .kind(),
                "property_identifier"
            );
        }
        let selected = control_case("src/refused-class-fields.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenClassField {
                class_name: "Healthy",
                class_text: healthy,
                outer_name: "safe",
                outer_text: "safe!: { retained: boolean }",
                name: "retained",
                property_text: "retained: boolean",
            },
            false,
        );
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture,
            &parsed,
            &output,
            "hidden",
            opaque_members,
        );
        if recovery {
            assert!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.reason == SkippedRegionReason::ParseError)
            );
        }
    }
    for refused in [
        "class Repeated { box!: { hidden: string }\nbox!: { hidden: number }\nsafe!: { unique: boolean } }",
        "class Repeated { box!: { hidden: string; hidden: number; unique: boolean } }",
        r"class Repeated { box!: { foo: string; unrelated: number; f\u006fo: boolean } }",
        "class Repeated { box!: { hidden: string }\nb\\u006fx!: { other: number } }",
    ] {
        let tree = control_tree(refused, false);
        assert!(!tree.root_node().has_error());
        let selected = control_case("src/ambiguous-class-fields.ts");
        let fixture = Fixture::new(selected, refused.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && matches!(
                        entity.canonical_name.as_str(),
                        "hidden" | "foo" | "unrelated" | "other"
                    ))
        );
        if refused.contains("unique: boolean") {
            let outer = if refused.contains("safe!:") {
                "safe!: { unique: boolean }"
            } else {
                "box!: { hidden: string; hidden: number; unique: boolean }"
            };
            control_field(
                &fixture,
                &parsed,
                &output,
                refused,
                &WrittenClassField {
                    class_name: "Repeated",
                    class_text: refused,
                    outer_name: if refused.contains("safe!:") {
                        "safe"
                    } else {
                        "box"
                    },
                    outer_text: outer,
                    name: "unique",
                    property_text: "unique: boolean",
                },
                false,
            );
        }
    }
    let value_only = "class ValueOnly { box = { hidden: 'value' } }";
    let tree = control_tree(value_only, false);
    assert!(!tree.root_node().has_error());
    let selected = control_case("src/value-only-class-fields.ts");
    let fixture = Fixture::new(selected, value_only.as_bytes());
    let (_, output) = control_frame(&fixture, selected);
    assert!(
        !output
            .document()
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Definition
                && site.syntax_kind == "typescript.class_field.property_identifier.definition"),
        "an initializer supplies no written type-property certificate"
    );
}
#[test]
fn nested_class_fields_refuse_unproved_shapes_and_owner_evidence() {
    use rootlight_adapter_sdk::{SyntaxFact, SyntaxKindLabel, testkit::MockParseProvider};
    refused_class_annotation_controls();
    let text = "class Owners { box!: { inside: string }\nhealthy: number }";
    let selected = control_case("src/retained-nested-class-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    control_field(
        &fixture,
        &parsed,
        &output,
        text,
        &WrittenClassField {
            class_name: "Owners",
            class_text: text,
            outer_name: "box",
            outer_text: "box!: { inside: string }",
            name: "inside",
            property_text: "inside: string",
        },
        false,
    );
    let outer_name = written_range(text, "box");
    let original = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.property_identifier.definition"
                && fact.span() == span(&fixture, outer_name)
        })
        .unwrap();
    let native = provider();
    let budget = limits();
    for mode in [
        "missing",
        "conflicting",
        "unavailable",
        "wrong-label",
        "wrong-owner-kind",
    ] {
        let mut facts = parsed.facts().to_vec();
        let replace = |source_span, label| {
            SyntaxFact::new(
                original.local_id(),
                original.parent(),
                original.kind(),
                source_span,
                original.depth(),
                label,
            )
        };
        match mode {
            "missing" => facts.retain(|fact| fact.local_id() != original.local_id()),
            "conflicting" => {
                let id = facts
                    .iter()
                    .map(SyntaxFact::local_id)
                    .max()
                    .unwrap()
                    .checked_add(1)
                    .unwrap();
                facts.push(SyntaxFact::new(
                    id,
                    original.parent(),
                    original.kind(),
                    span(&fixture, written_range(text, "inside")),
                    original.depth(),
                    original.syntax_kind().clone(),
                ));
            }
            "unavailable" => {
                let full = (outer_name.1 + 1, outer_name.1 + 4);
                assert_eq!(&text[full.0..full.1], ": {");
                let replacement = replace(span(&fixture, full), original.syntax_kind().clone());
                assert!(
                    rootlight_adapter_sdk::structural_captured_name_for_fact(
                        "typescript",
                        &replacement,
                        &text[full.0..full.1],
                        budget.ir().max_string_bytes
                    )
                    .is_none()
                );
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == original.local_id())
                    .unwrap() = replacement;
            }
            "wrong-label" => {
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == original.local_id())
                    .unwrap() = replace(
                    original.span(),
                    SyntaxKindLabel::new("typescript.identifier.definition").unwrap(),
                );
            }
            "wrong-owner-kind" => {
                let owner = facts
                    .iter_mut()
                    .find(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == "typescript.class.declaration"
                            && fact.span() == span(&fixture, (0, text.len()))
                    })
                    .unwrap();
                *owner = SyntaxFact::new(
                    owner.local_id(),
                    owner.parent(),
                    owner.kind(),
                    owner.span(),
                    owner.depth(),
                    SyntaxKindLabel::new("typescript.interface.declaration").unwrap(),
                );
            }
            _ => unreachable!(),
        }
        let mock = MockParseProvider::new(
            native.capabilities().clone(),
            facts,
            parsed.diagnostics().to_vec(),
            parsed.report().coverage().clone(),
        )
        .with_syntax_nodes(
            parsed
                .report()
                .resources()
                .syntax_nodes()
                .checked_add(1)
                .unwrap(),
        );
        let frontend = TreeSitterAnalyzer::new(
            Arc::new(mock),
            producer_identity(),
            language(selected),
            selected.frontend,
            content_hash(BINARY_SEED),
        )
        .unwrap();
        let input = control_request(&fixture, selected, EncodingId::utf8(), &budget);
        let refused = analyze(&frontend, &input, &ExtensionSupport::default());
        validate_ir_document(
            refused.document(),
            budget.ir(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        assert!(!refused.document().entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside"), "{mode}: unavailable outer cannot donate its Class ancestor");
        assert!(
            !refused
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition
                    && site.source.span() == span(&fixture, written_range(text, "inside"))
                    && matches!(site.target, OccurrenceTarget::Resolved { .. })),
            "{mode}"
        );
        assert!(
            refused
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.source.span() == span(&fixture, written_range(text, "inside: string"))),
            "{mode}: withheld child remains accounted"
        );
        let (_, class) = definition(
            &fixture,
            &refused,
            "Owners",
            if mode == "wrong-owner-kind" {
                EntityKind::Interface
            } else {
                EntityKind::Class
            },
            written_range(text, "Owners"),
            (0, text.len()),
        );
        if mode == "wrong-label" {
            let (site, owner) = definition(
                &fixture,
                &refused,
                "box",
                EntityKind::Field,
                outer_name,
                written_range(text, "box!: { inside: string }"),
            );
            assert_eq!(site.syntax_kind, "typescript.identifier.definition");
            owned(
                &fixture,
                &refused,
                site,
                owner,
                class.id,
                written_range(text, "box!: { inside: string }"),
            );
        }
        let (site, healthy) = definition(
            &fixture,
            &refused,
            "healthy",
            EntityKind::Field,
            written_range(text, "healthy"),
            written_range(text, "healthy: number"),
        );
        owned(
            &fixture,
            &refused,
            site,
            healthy,
            class.id,
            written_range(text, "healthy: number"),
        );
    }
}

#[test]
fn nested_class_fields_rebind_encoded_sources_at_exact_quota() {
    let class = "class Encoded<T> { box!: { readonly \u{3bb}?: T; other: number } }";
    let text = format!("// \u{394}\u{1f642}\r\n{class}\r\n");
    let expected = WrittenClassField {
        class_name: "Encoded",
        class_text: class,
        outer_name: "box",
        outer_text: "box!: { readonly \u{3bb}?: T; other: number }",
        name: "\u{3bb}",
        property_text: "readonly \u{3bb}?: T",
    };
    for (encoding, little) in [
        ("utf-8", None),
        ("utf-16le", Some(true)),
        ("utf-16be", Some(false)),
    ] {
        let raw = if let Some(little) = little {
            let mut raw = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in text.encode_utf16() {
                raw.extend_from_slice(&if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            raw
        } else {
            text.as_bytes().to_vec()
        };
        let selected = control_case("src/encoded-nested-class-fields.ts");
        let fixture = Fixture::new(selected, &raw);
        let native = Arc::new(provider());
        let frontend = analyzer(&native, selected);
        let budget = limits();
        let encoding_id = EncodingId::new(encoding).unwrap();
        let input = control_request(&fixture, selected, encoding_id.clone(), &budget);
        let required = native
            .required_syntax_fact_count(&input.to_parse_request(), &deadline())
            .unwrap();
        assert!(required > 1);
        let exact = limits_with_syntax_records(required);
        let exact_input = control_request(&fixture, selected, encoding_id.clone(), &exact);
        let (fresh, artifact) = frontend
            .analyze_and_capture(
                &exact_input,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            required
        );
        let parsed = execute_parse(
            native.as_ref(),
            &exact_input.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let field = control_field(
            &fixture,
            &parsed,
            &fresh,
            &text,
            &expected,
            little.is_some(),
        );
        let physical = physical_range(&text, written_range(&text, "\u{3bb}"), little.is_some());
        if let Some(little) = little {
            let authored = "\u{3bb}"
                .encode_utf16()
                .flat_map(|unit| {
                    if little {
                        unit.to_le_bytes()
                    } else {
                        unit.to_be_bytes()
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(&raw[physical.0..physical.1], authored);
            assert_ne!(
                content_hash(&raw[physical.0..physical.1]),
                content_hash("\u{3bb}".as_bytes())
            );
        } else {
            assert_eq!(&raw[physical.0..physical.1], "\u{3bb}".as_bytes());
        }
        assert_eq!(fresh.document().files[0].encoding, encoding);
        assert_eq!(fresh.document().files[0].content_hash, content_hash(&raw));
        let next = fixture.next_generation();
        let next_input = control_request(&next, selected, encoding_id, &exact);
        let replay = frontend
            .analyze_from_artifact(
                &next_input,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let parsed = execute_parse(
            native.as_ref(),
            &next_input.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        assert_eq!(
            control_field(&next, &parsed, &replay, &text, &expected, little.is_some()),
            field
        );
        assert_ne!(fixture.source.generation(), next.source.generation());
        assert!(
            replay
                .document()
                .occurrences
                .iter()
                .all(|site| site.source.generation() == next.source.generation())
        );
        validate_ir_document(replay.document(), exact.ir(), &ExtensionSupport::default()).unwrap();
        let small = limits_with_syntax_records(required - 1);
        let error = frontend
            .analyze_and_capture(
                &control_request(
                    &fixture,
                    selected,
                    EncodingId::new(encoding).unwrap(),
                    &small,
                ),
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap_err();
        assert!(
            matches!(error, AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit }) if observed == required && limit == required - 1),
            "{error:?}"
        );
        let cancelled = Cancellation::new();
        assert!(cancelled.cancel(CancellationReason::ClientRequest));
        assert!(matches!(
            native.required_syntax_fact_count(&input.to_parse_request(), &cancelled),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        ));
        assert!(matches!(
            frontend.analyze_from_artifact(
                &exact_input,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &cancelled
            ),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        ));
        assert_eq!(native.stats().checked_out_parsers, 0);
    }
}
