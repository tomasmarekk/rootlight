//! Array element properties retain the actual Interface Field that owns their annotation.
//! The whole original and all three existing outer owners precede the missing-field probe.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, OccurrenceRecord};
use std::{
    collections::BTreeSet,
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

const ORIGINAL: &[u8] = include_bytes!(
    "../fixtures/typescript_interface_array_properties/packages/template-compiler/types/index.d.ts"
);
const INTERFACE: (usize, usize) = (2147, 3667);
const INTERFACE_NAME: (usize, usize) = (2157, 2167);
const INTERFACE_BODY: (usize, usize) = (2168, 3667);
struct Property {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
}
struct OuterField {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    annotation: (usize, usize),
    array: (usize, usize),
    body: (usize, usize),
    properties: &'static [Property],
}
const OUTERS: &[OuterField] = &[
    OuterField {
        name: "attrsList",
        name_span: (2199, 2208),
        full: (2199, 2240),
        annotation: (2208, 2240),
        array: (2210, 2240),
        body: (2210, 2238),
        properties: &[
            Property {
                name: "name",
                name_span: (2212, 2216),
                full: (2212, 2224),
                text: "name: string",
            },
            Property {
                name: "value",
                name_span: (2226, 2231),
                full: (2226, 2236),
                text: "value: any",
            },
        ],
    },
    OuterField {
        name: "attrs",
        name_span: (2500, 2505),
        full: (2500, 2538),
        annotation: (2506, 2538),
        array: (2508, 2538),
        body: (2508, 2536),
        properties: &[
            Property {
                name: "name",
                name_span: (2510, 2514),
                full: (2510, 2522),
                text: "name: string",
            },
            Property {
                name: "value",
                name_span: (2524, 2529),
                full: (2524, 2534),
                text: "value: any",
            },
        ],
    },
    OuterField {
        name: "props",
        name_span: (2542, 2547),
        full: (2542, 2583),
        annotation: (2548, 2583),
        array: (2550, 2583),
        body: (2550, 2581),
        properties: &[
            Property {
                name: "name",
                name_span: (2552, 2556),
                full: (2552, 2564),
                text: "name: string",
            },
            Property {
                name: "value",
                name_span: (2566, 2571),
                full: (2566, 2579),
                text: "value: string",
            },
        ],
    },
];

fn case() -> LanguageCase {
    LanguageCase {
        path: "packages/template-compiler/types/index.d.ts",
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
    source(site.evidence.source.as_ref().unwrap(), fixture, full);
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
fn original_interface_array_fields_own_all_written_element_properties() {
    assert_eq!(ORIGINAL.len(), 5_430);
    assert_eq!(
        ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
        247
    );
    assert_eq!(&ORIGINAL[INTERFACE_NAME.0..INTERFACE_NAME.1], b"ASTElement");
    let tree = direct_tree();
    let interface = node(&tree, INTERFACE, "interface_declaration");
    let interface_name = node(&tree, INTERFACE_NAME, "type_identifier");
    let interface_body = node(&tree, INTERFACE_BODY, "interface_body");
    let export = interface.parent().unwrap();
    assert_eq!(export.kind(), "export_statement");
    assert_eq!(export.parent(), Some(tree.root_node()));
    assert_eq!(interface.child_by_field_name("name"), Some(interface_name));
    assert_eq!(interface.child_by_field_name("body"), Some(interface_body));
    assert_eq!(interface_body.parent(), Some(interface));
    for expected in OUTERS {
        let outer = node(&tree, expected.full, "property_signature");
        let outer_name = node(&tree, expected.name_span, "property_identifier");
        let annotation = node(&tree, expected.annotation, "type_annotation");
        let array = node(&tree, expected.array, "array_type");
        let body = node(&tree, expected.body, "object_type");
        assert_eq!(outer.parent(), Some(interface_body));
        assert_eq!(outer.child_by_field_name("name"), Some(outer_name));
        assert_eq!(outer.child_by_field_name("type"), Some(annotation));
        assert_eq!(annotation.parent(), Some(outer));
        assert_eq!(annotation.named_child_count(), 1);
        assert_eq!(annotation.named_child(0), Some(array));
        assert_eq!(array.parent(), Some(annotation));
        assert_eq!(array.named_child_count(), 1);
        assert_eq!(array.named_child(0), Some(body));
        assert_eq!(body.parent(), Some(array));
        assert_eq!(expected.body.0, expected.array.0);
        assert_eq!(expected.body.1 + 2, expected.array.1);
        assert_eq!(&ORIGINAL[expected.body.1..expected.array.1], b"[]");
        assert_eq!(&ORIGINAL[outer_name.byte_range()], expected.name.as_bytes());
        assert_eq!(body.child(0).unwrap().kind(), "{");
        let last = u32::try_from(body.child_count().checked_sub(1).unwrap()).unwrap();
        assert_eq!(body.child(last).unwrap().kind(), "}");
        for property in expected.properties {
            let written = node(&tree, property.full, "property_signature");
            let name = node(&tree, property.name_span, "property_identifier");
            assert_eq!(written.parent(), Some(body));
            assert_eq!(written.child_by_field_name("name"), Some(name));
            assert_eq!(&ORIGINAL[name.byte_range()], property.name.as_bytes());
            assert_eq!(&ORIGINAL[written.byte_range()], property.text.as_bytes());
        }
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
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.interface.declaration"
                && fact.span() == span(&fixture, INTERFACE)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        declarations.len(),
        1,
        "existing exact native Interface declaration"
    );
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.type_identifier.definition"
                && fact.span() == span(&fixture, INTERFACE_NAME)
                && fact.parent() == Some(declarations[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names.len(),
        1,
        "existing exact native Interface name Definition"
    );
    let (site, owner) = definition(
        &fixture,
        &output,
        "ASTElement",
        EntityKind::Interface,
        INTERFACE_NAME,
        INTERFACE,
    );
    assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
    owned(&fixture, &output, site, owner, modules[0].id, INTERFACE);
    let mut outer_ids = BTreeSet::new();
    for expected in OUTERS {
        let fields = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span() == span(&fixture, expected.full)
                    && fact.parent() == Some(declarations[0].local_id())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            fields.len(),
            1,
            "existing exact outer Field with actual native Interface parent"
        );
        let names = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str() == "typescript.property_identifier.definition"
                    && fact.span() == span(&fixture, expected.name_span)
                    && fact.parent() == Some(fields[0].local_id())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            names.len(),
            1,
            "existing exact generic outer Field name Definition"
        );
        let (site, outer) = definition(
            &fixture,
            &output,
            expected.name,
            EntityKind::Field,
            expected.name_span,
            expected.full,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.property_identifier.definition"
        );
        owned(&fixture, &output, site, outer, owner.id, expected.full);
        assert!(
            outer_ids.insert(outer.id),
            "each written outer Field has its own identity"
        );
    }
    // Every existing outer carrier precedes the first missing element property.
    assert_eq!(outer_ids.len(), 3);
    let mut identities = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for expected in OUTERS {
        let (_, outer) = definition(
            &fixture,
            &output,
            expected.name,
            EntityKind::Field,
            expected.name_span,
            expected.full,
        );
        let native_outer = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span() == span(&fixture, expected.full)
            })
            .collect::<Vec<_>>();
        assert_eq!(native_outer.len(), 1);
        for property in expected.properties {
            let (site, field) = definition(
                &fixture,
                &output,
                property.name,
                EntityKind::Field,
                property.name_span,
                property.full,
            );
            owned(&fixture, &output, site, field, outer.id, property.full);
            assert!(
                identities.insert(field.id),
                "each actual outer/name group has its own Field identity"
            );
            assert!(
                definitions.insert(site.id),
                "each written element Definition has a distinct FactId"
            );
            let native = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.field.declaration"
                        && fact.span() == span(&fixture, property.full)
                        && fact.parent() == Some(native_outer[0].local_id())
                })
                .collect::<Vec<_>>();
            assert_eq!(
                native.len(),
                1,
                "element Field retains its direct outer native parent"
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
                "element name preserves native parent and lowered syntax"
            );
        }
        assert_eq!(
            output
                .document()
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Field
                        && entity.container == Some(ContainerRef::Entity(outer.id))
                })
                .count(),
            expected.properties.len()
        );
    }
    assert_eq!(identities.len(), 6);
    assert_eq!(definitions.len(), 6);
    assert!(identities.is_disjoint(&outer_ids));
}

struct WrittenField<'a> {
    interface_name: &'a str,
    interface_text: &'a str,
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
    expected: &WrittenField<'_>,
    utf16: bool,
) -> SymbolId {
    let full = written_range(text, expected.interface_text);
    let start = full.0
        + expected
            .interface_text
            .find(expected.interface_name)
            .unwrap();
    let (_, interface) = definition(
        fixture,
        output,
        expected.interface_name,
        EntityKind::Interface,
        physical_range(text, (start, start + expected.interface_name.len()), utf16),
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
    owned(fixture, output, site, owner, interface.id, outer_full);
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
        "typescript.interface_field.property_identifier.definition"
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
fn interface_array_fields_keep_distinct_direct_owners() {
    let first = "interface First<T> { readonly left?: { readonly value?: T }[]; right: { value: number }[]; direct: { keptDirect: boolean } }";
    let second = "interface Second { left: { value: string }[] }";
    let kept_class = "class KeptClass { holder!: { keptClass: boolean } }";
    let kept_alias = "type KeptAlias = { holder: { keptAlias: boolean } }";
    let fields = [
        WrittenField {
            interface_name: "First",
            interface_text: first,
            outer_name: "left",
            outer_text: "readonly left?: { readonly value?: T }[]",
            name: "value",
            property_text: "readonly value?: T",
        },
        WrittenField {
            interface_name: "First",
            interface_text: first,
            outer_name: "right",
            outer_text: "right: { value: number }[]",
            name: "value",
            property_text: "value: number",
        },
        WrittenField {
            interface_name: "Second",
            interface_text: second,
            outer_name: "left",
            outer_text: "left: { value: string }[]",
            name: "value",
            property_text: "value: string",
        },
    ];
    for path in [
        "src/interface-array-fields.ts",
        "src/interface-array-fields.tsx",
    ] {
        let selected = control_case(path);
        let text = format!("export {first}\n{second}\n{kept_class}\n{kept_alias}\n");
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
            "same spelling retains distinct actual Interface/Field owners"
        );
        for field in &fields {
            let inner = node(
                &tree,
                written_range(&text, field.property_text),
                "property_signature",
            );
            let body = inner.parent().unwrap();
            assert_eq!(body.kind(), "object_type");
            let array = body.parent().unwrap();
            assert_eq!(array.kind(), "array_type");
            assert_eq!(array.named_child_count(), 1);
            assert_eq!(array.named_child(0), Some(body));
            assert_eq!(array.child_count(), 3);
            let open = array.child(1).unwrap();
            let close = array.child(2).unwrap();
            assert_eq!(open.kind(), "[");
            assert_eq!(close.kind(), "]");
            assert_eq!(&text.as_bytes()[open.byte_range()], b"[");
            assert_eq!(&text.as_bytes()[close.byte_range()], b"]");
            assert_eq!(&text.as_bytes()[body.end_byte()..array.end_byte()], b"[]");
            let annotation = array.parent().unwrap();
            assert_eq!(annotation.kind(), "type_annotation");
            assert_eq!(annotation.named_child_count(), 1);
            assert_eq!(annotation.named_child(0), Some(array));
            let outer = annotation.parent().unwrap();
            assert_eq!(outer.kind(), "property_signature");
            assert_eq!(outer.child_by_field_name("type"), Some(annotation));
            let interface_body = outer.parent().unwrap();
            assert_eq!(interface_body.kind(), "interface_body");
            assert_eq!(
                interface_body.parent().unwrap().kind(),
                "interface_declaration"
            );
            for anonymous in [body, array] {
                let range = (anonymous.start_byte(), anonymous.end_byte());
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
                    "no anonymous object or array Entity is invented"
                );
            }
        }
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenField {
                interface_name: "First",
                interface_text: first,
                outer_name: "direct",
                outer_text: "direct: { keptDirect: boolean }",
                name: "keptDirect",
                property_text: "keptDirect: boolean",
            },
            false,
        );
        for (name, kind, owner_text, outer_text, inner_name, inner_text, outer_marker, marker) in [
            (
                "KeptClass",
                EntityKind::Class,
                kept_class,
                "holder!: { keptClass: boolean }",
                "keptClass",
                "keptClass: boolean",
                "typescript.property_identifier.definition",
                "typescript.class_field.property_identifier.definition",
            ),
            (
                "KeptAlias",
                EntityKind::TypeAlias,
                kept_alias,
                "holder: { keptAlias: boolean }",
                "keptAlias",
                "keptAlias: boolean",
                "typescript.type_alias.property_identifier.definition",
                "typescript.alias_field.property_identifier.definition",
            ),
        ] {
            let (_, owner) = definition(
                &fixture,
                &output,
                name,
                kind,
                written_range(&text, name),
                written_range(&text, owner_text),
            );
            let outer_full = written_range(&text, outer_text);
            let (site, outer) = definition(
                &fixture,
                &output,
                "holder",
                EntityKind::Field,
                (outer_full.0, outer_full.0 + "holder".len()),
                outer_full,
            );
            assert_eq!(site.syntax_kind, outer_marker);
            owned(&fixture, &output, site, outer, owner.id, outer_full);
            let full = written_range(&text, inner_text);
            let (site, inner) = definition(
                &fixture,
                &output,
                inner_name,
                EntityKind::Field,
                written_range(&text, inner_name),
                full,
            );
            assert_eq!(site.syntax_kind, marker);
            owned(&fixture, &output, site, inner, outer.id, full);
        }
        let changed_first = first.replace("value: number", "value: boolean");
        let changed_text = format!("// \u{394}\u{1f642}\nexport {changed_first}\n{second}\n");
        let changed = Fixture::new(selected, changed_text.as_bytes());
        let (parsed, output) = control_frame(&changed, selected);
        for (index, field) in fields.iter().enumerate() {
            let changed_field = WrittenField {
                interface_text: if field.interface_name == "First" {
                    &changed_first
                } else {
                    second
                },
                outer_text: if field.outer_name == "right" {
                    "right: { value: boolean }[]"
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
                "source prefixes and property types preserve actual owner/name IDs"
            );
        }
    }
}

fn refused_array_annotation_controls() {
    let text = "declare let written: { present: string }[];";
    let selected = control_case("src/written-variable-array.ts");
    let tree = control_tree(text, false);
    assert!(!tree.root_node().has_error());
    let variable_full = written_range(text, "written: { present: string }[]");
    let variable_node = node(&tree, variable_full, "variable_declarator");
    let body = node(
        &tree,
        written_range(text, "{ present: string }"),
        "object_type",
    );
    let array = body.parent().unwrap();
    assert_eq!(array.kind(), "array_type");
    assert_eq!(&text[body.end_byte()..array.end_byte()], "[]");
    let annotation = array.parent().unwrap();
    assert_eq!(annotation.parent(), Some(variable_node));
    assert_eq!(variable_node.child_by_field_name("type"), Some(annotation));
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    let (site, variable) = definition(
        &fixture,
        &output,
        "written",
        EntityKind::Variable,
        written_range(text, "written"),
        variable_full,
    );
    assert_eq!(site.syntax_kind, "typescript.identifier.definition");
    let Some(ContainerRef::Entity(parent)) = variable.container else {
        panic!("actual Variable container")
    };
    owned(&fixture, &output, site, variable, parent, variable_full);
    let full = written_range(text, "present: string");
    let (site, field) = definition(
        &fixture,
        &output,
        "present",
        EntityKind::Field,
        written_range(text, "present"),
        full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.variable_field.property_identifier.definition"
    );
    owned(&fixture, &output, site, field, variable.id, full);
    let parents = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.variable.declaration"
                && fact.span() == span(&fixture, variable_full)
        })
        .collect::<Vec<_>>();
    assert_eq!(parents.len(), 1);
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(&fixture, full)
                && fact.parent() == Some(parents[0].local_id()))
            .count(),
        1
    );
    let healthy = "interface Healthy { safe: { retained: boolean }[] }";
    for (refused, recovery, opaque_members) in [
        ("interface Wrong { box: { hidden: string }[][] }", false, 1),
        (
            "interface Wrong { box: Array<{ hidden: string }> }",
            false,
            1,
        ),
        ("interface Wrong { box: ({ hidden: string })[] }", false, 0),
        (
            "interface Wrong { box: readonly { hidden: string }[] }",
            false,
            0,
        ),
        (
            "interface Wrong { box: { hidden: string }[] | null }",
            false,
            1,
        ),
        (
            "interface Wrong { box: { hidden: string }[] & Healthy }",
            false,
            1,
        ),
        ("interface Wrong { box: [{ hidden: string }] }", false, 1),
        (
            "interface Wrong { box: { deeper: { hidden: string } }[] }",
            false,
            1,
        ),
        ("declare let wrong: { hidden: string }[][];", false, 1),
        ("class Wrong { box!: { hidden: string }[] }", false, 1),
        ("type Wrong = { box: { hidden: string }[] }", false, 1),
        (
            "declare const key: unique symbol; interface Wrong { [key]: { hidden: string }[] }",
            false,
            0,
        ),
        ("interface Wrong { 'box': { hidden: string }[] }", false, 0),
        ("interface Wrong { box: { hidden: ; }[] }", true, 0),
    ] {
        let text = format!("{healthy}\n{refused}\n");
        let tree = control_tree(&text, false);
        assert_eq!(tree.root_node().has_error(), recovery, "{refused}");
        if !recovery {
            let written = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            assert_eq!(
                written.child_by_field_name("name").unwrap().kind(),
                "property_identifier"
            );
            let body = written.parent().unwrap();
            assert_eq!(body.kind(), "object_type");
            let array = body.parent().unwrap();
            if refused.starts_with("declare let wrong:") {
                assert_eq!(array.kind(), "array_type");
                assert_eq!(&text[body.end_byte()..array.end_byte()], "[]");
                let outer_array = array.parent().unwrap();
                assert_eq!(outer_array.kind(), "array_type");
                assert_eq!(&text[array.end_byte()..outer_array.end_byte()], "[]");
                assert_eq!(outer_array.parent().unwrap().kind(), "type_annotation");
            }
            let exact = array.kind() == "array_type"
                && array.named_child_count() == 1
                && array.named_child(0) == Some(body)
                && array.parent().is_some_and(|annotation| {
                    annotation.kind() == "type_annotation"
                        && annotation.parent().is_some_and(|outer| {
                            outer.kind() == "property_signature"
                                && outer.child_by_field_name("type") == Some(annotation)
                                && outer
                                    .child_by_field_name("name")
                                    .is_some_and(|name| name.kind() == "property_identifier")
                                && outer.parent().is_some_and(|owner| {
                                    owner.kind() == "interface_body"
                                        && owner.parent().is_some_and(|named| {
                                            named.kind() == "interface_declaration"
                                                && named.child_by_field_name("body") == Some(owner)
                                        })
                                })
                        })
                });
            assert!(
                !exact,
                "refused CST cannot supply the exact one-array Interface Field path"
            );
        }
        let selected = control_case("src/refused-interface-array-fields.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenField {
                interface_name: "Healthy",
                interface_text: healthy,
                outer_name: "safe",
                outer_text: "safe: { retained: boolean }[]",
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
        "interface Repeated { box: { hidden: string }[]; box: { hidden: number }[]; safe: { unique: boolean }[] }",
        "interface Repeated { box: { hidden: string; hidden: number; unique: boolean }[] }",
        r"interface Repeated { box: { foo: string; unrelated: number; f\u006fo: boolean }[] }",
        r"interface Repeated { box: { hidden: string }[]; b\u006fx: { other: number }[] }",
    ] {
        let tree = control_tree(refused, false);
        assert!(!tree.root_node().has_error());
        let selected = control_case("src/ambiguous-interface-array-fields.ts");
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
            let outer = if refused.contains("safe:") {
                "safe: { unique: boolean }[]"
            } else {
                "box: { hidden: string; hidden: number; unique: boolean }[]"
            };
            control_field(
                &fixture,
                &parsed,
                &output,
                refused,
                &WrittenField {
                    interface_name: "Repeated",
                    interface_text: refused,
                    outer_name: if refused.contains("safe:") {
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
}

#[test]
fn interface_array_fields_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxFact, SyntaxKindLabel, testkit::MockParseProvider};
    refused_array_annotation_controls();
    let text = "interface Owners { box: { inside: string }[]\nhealthy: number }";
    let selected = control_case("src/retained-interface-array-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    control_field(
        &fixture,
        &parsed,
        &output,
        text,
        &WrittenField {
            interface_name: "Owners",
            interface_text: text,
            outer_name: "box",
            outer_text: "box: { inside: string }[]",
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
                let full = (outer_name.1, outer_name.1 + 3);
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
                            && fact.syntax_kind().as_str() == "typescript.interface.declaration"
                            && fact.span() == span(&fixture, (0, text.len()))
                    })
                    .unwrap();
                *owner = SyntaxFact::new(
                    owner.local_id(),
                    owner.parent(),
                    owner.kind(),
                    owner.span(),
                    owner.depth(),
                    SyntaxKindLabel::new("typescript.class.declaration").unwrap(),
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
        assert!(!refused.document().entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside"), "{mode}: unavailable outer cannot donate its Interface ancestor");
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
        let (_, interface) = definition(
            &fixture,
            &refused,
            "Owners",
            if mode == "wrong-owner-kind" {
                EntityKind::Class
            } else {
                EntityKind::Interface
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
                written_range(text, "box: { inside: string }[]"),
            );
            assert_eq!(site.syntax_kind, "typescript.identifier.definition");
            owned(
                &fixture,
                &refused,
                site,
                owner,
                interface.id,
                written_range(text, "box: { inside: string }[]"),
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
            interface.id,
            written_range(text, "healthy: number"),
        );
    }
}

#[test]
fn interface_array_fields_rebind_encoded_sources_at_exact_quota() {
    let interface = "interface Encoded<T> { box?: { readonly \u{3bb}?: T; other: number }[] }";
    let text = format!("// \u{394}\u{1f642}\r\n{interface}\r\n");
    let expected = WrittenField {
        interface_name: "Encoded",
        interface_text: interface,
        outer_name: "box",
        outer_text: "box?: { readonly \u{3bb}?: T; other: number }[]",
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
        let selected = control_case("src/encoded-interface-array-fields.ts");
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
