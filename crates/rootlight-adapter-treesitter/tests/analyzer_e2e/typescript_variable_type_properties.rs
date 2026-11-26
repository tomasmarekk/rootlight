//! Explicit Variable annotations retain their real written declarator owner.
//! All five existing Variable records precede the first missing-property probe.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, OccurrenceRecord};
use std::{
    collections::BTreeSet,
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

struct Property {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
}
struct Variable {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    annotation: (usize, usize),
    body: (usize, usize),
    array: Option<(usize, usize)>,
    initializer: Option<(usize, usize)>,
    native_parent: (usize, usize),
    properties: &'static [Property],
}
struct Original {
    path: &'static str,
    bytes: &'static [u8],
    length: usize,
    crlf: usize,
    variables: &'static [Variable],
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "test/e2e/svg.spec.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_variable_type_properties/test/e2e/svg.spec.ts"
        ),
        length: 4312,
        crlf: 151,
        variables: &[Variable {
            name: "globalStats",
            name_span: (89, 100),
            full: (89, 142),
            annotation: (100, 142),
            body: (102, 140),
            array: Some((102, 142)),
            initializer: None,
            native_parent: (0, 4312),
            properties: &[
                Property {
                    name: "label",
                    name_span: (107, 112),
                    full: (107, 120),
                    text: "label: string",
                },
                Property {
                    name: "value",
                    name_span: (124, 129),
                    full: (124, 137),
                    text: "value: number",
                },
            ],
        }],
    },
    Original {
        path: "test/test-env.d.ts",
        bytes: include_bytes!("../fixtures/typescript_variable_type_properties/test/test-env.d.ts"),
        length: 821,
        crlf: 36,
        variables: &[Variable {
            name: "jasmine",
            name_span: (661, 668),
            full: (661, 819),
            annotation: (668, 819),
            body: (670, 819),
            array: None,
            initializer: None,
            native_parent: (0, 821),
            properties: &[Property {
                name: "createSpy",
                name_span: (675, 684),
                full: (675, 780),
                text: "createSpy: (id?: string) => {\r\n    (...args: any[]): any\r\n    calls: {\r\n      count(): number\r\n    }\r\n  }",
            }],
        }],
    },
    Original {
        path: "test/unit/features/v3/reactivity/ref.spec.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_variable_type_properties/test/unit/features/v3/reactivity/ref.spec.ts"
        ),
        length: 9709,
        crlf: 421,
        variables: &[Variable {
            name: "a",
            name_span: (6800, 6801),
            full: (6800, 6847),
            annotation: (6801, 6828),
            body: (6803, 6828),
            array: None,
            initializer: Some((6831, 6847)),
            native_parent: (6787, 7009),
            properties: &[Property {
                name: "x",
                name_span: (6805, 6806),
                full: (6805, 6826),
                text: "x: number | undefined",
            }],
        }],
    },
    Original {
        path: "types/test/v3/reactivity-test.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_variable_type_properties/types/test/v3/reactivity-test.ts"
        ),
        length: 9488,
        crlf: 397,
        variables: &[
            Variable {
                name: "obj",
                name_span: (5321, 5324),
                full: (5321, 5437),
                annotation: (5324, 5391),
                body: (5326, 5391),
                array: None,
                initializer: Some((5394, 5437)),
                native_parent: (5310, 6245),
                properties: &[
                    Property {
                        name: "a",
                        name_span: (5333, 5334),
                        full: (5333, 5342),
                        text: "a: number",
                    },
                    Property {
                        name: "b",
                        name_span: (5348, 5349),
                        full: (5348, 5362),
                        text: "b: Ref<number>",
                    },
                    Property {
                        name: "c",
                        name_span: (5368, 5369),
                        full: (5368, 5386),
                        text: "c: number | string",
                    },
                ],
            },
            Variable {
                name: "obj",
                name_span: (6284, 6287),
                full: (6284, 6308),
                annotation: (6287, 6303),
                body: (6289, 6303),
                array: None,
                initializer: Some((6306, 6308)),
                native_parent: (6273, 6373),
                properties: &[Property {
                    name: "x",
                    name_span: (6291, 6292),
                    full: (6291, 6301),
                    text: "x?: number",
                }],
            },
        ],
    },
];

fn case(info: &Original) -> LanguageCase {
    LanguageCase {
        path: info.path,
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

fn direct_tree(info: &Original) -> Tree {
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
            &mut |offset, _| &info.bytes[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .expect("bounded independent native parse of the whole original");
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, info.bytes.len()));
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

fn frame(fixture: &Fixture, info: &Original) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case(info), &budget);
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    let output = execute_analysis(
        &analyzer(&native, case(info)),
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
    assert_eq!(fixture.source.content_hash(), content_hash(info.bytes));
    assert_eq!(output.document().files.len(), 1);
    assert_eq!(output.document().files[0].path, case(info).path);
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

fn native_geometry(info: &Original) {
    assert_eq!(info.bytes.len(), info.length);
    assert_eq!(
        info.bytes
            .windows(2)
            .filter(|pair| *pair == b"\r\n")
            .count(),
        info.crlf
    );
    let tree = direct_tree(info);
    for expected in info.variables {
        let variable = node(&tree, expected.full, "variable_declarator");
        let name = node(&tree, expected.name_span, "identifier");
        let annotation = node(&tree, expected.annotation, "type_annotation");
        let body = node(&tree, expected.body, "object_type");
        assert_eq!(variable.child_by_field_name("name"), Some(name));
        assert_eq!(variable.child_by_field_name("type"), Some(annotation));
        assert_eq!(name.parent(), Some(variable));
        assert_eq!(annotation.parent(), Some(variable));
        assert_eq!(annotation.named_child_count(), 1);
        assert_eq!(&info.bytes[name.byte_range()], expected.name.as_bytes());
        let declaration = variable.parent().unwrap();
        assert_eq!(declaration.kind(), "lexical_declaration");
        if expected.native_parent == (0, info.length) {
            let ambient = declaration.parent().unwrap();
            assert_eq!(ambient.kind(), "ambient_declaration");
            assert_eq!(ambient.parent(), Some(tree.root_node()));
        } else {
            let block = node(&tree, expected.native_parent, "statement_block");
            assert_eq!(declaration.parent(), Some(block));
        }
        if let Some(range) = expected.array {
            let array = node(&tree, range, "array_type");
            assert_eq!(annotation.named_child(0), Some(array));
            assert_eq!(array.parent(), Some(annotation));
            assert_eq!(array.named_child_count(), 1);
            assert_eq!(array.named_child(0), Some(body));
            assert_eq!(body.parent(), Some(array));
            assert_eq!(range, (expected.body.0, expected.body.1 + 2));
            assert_eq!(&info.bytes[expected.body.1..range.1], b"[]");
        } else {
            assert_eq!(annotation.named_child(0), Some(body));
            assert_eq!(body.parent(), Some(annotation));
        }
        assert_eq!(body.child(0).unwrap().kind(), "{");
        let last = u32::try_from(body.child_count().checked_sub(1).unwrap()).unwrap();
        assert_eq!(body.child(last).unwrap().kind(), "}");
        match expected.initializer {
            Some(range) => {
                let initializer = node(&tree, range, "object");
                assert_eq!(variable.child_by_field_name("value"), Some(initializer));
                assert_eq!(initializer.parent(), Some(variable));
                assert!(expected.annotation.1 <= initializer.start_byte());
            }
            None => assert!(variable.child_by_field_name("value").is_none()),
        }
        for property in expected.properties {
            let written = node(&tree, property.full, "property_signature");
            let name = node(&tree, property.name_span, "property_identifier");
            assert_eq!(written.parent(), Some(body));
            assert_eq!(written.child_by_field_name("name"), Some(name));
            assert_eq!(&info.bytes[name.byte_range()], property.name.as_bytes());
            assert_eq!(&info.bytes[written.byte_range()], property.text.as_bytes());
        }
    }
}

#[test]
fn whole_original_variable_annotations_keep_written_properties_under_variables() {
    assert_eq!(ORIGINALS.len(), 4);
    assert_eq!(
        ORIGINALS.iter().map(|info| info.bytes.len()).sum::<usize>(),
        24_330
    );
    let mut frames = Vec::new();
    let mut variables = BTreeSet::new();
    for info in ORIGINALS {
        native_geometry(info);
        let fixture = Fixture::new(case(info), info.bytes);
        let (parsed, output) = frame(&fixture, info);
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
        for expected in info.variables {
            let native = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.variable.declaration"
                        && fact.span() == span(&fixture, expected.full)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                native.len(),
                1,
                "one actual full native Variable declarator"
            );
            let native = native[0];
            let parent = parsed
                .facts()
                .iter()
                .find(|fact| Some(fact.local_id()) == native.parent())
                .unwrap();
            assert_eq!(parent.span(), span(&fixture, expected.native_parent));
            if expected.native_parent == (0, info.length) {
                assert_eq!(parent.kind(), SyntaxFactKind::Module);
            } else {
                assert_eq!(parent.kind(), SyntaxFactKind::Scope);
                assert_eq!(parent.syntax_kind().as_str(), "typescript.block.scope");
            }
            let names = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "typescript.identifier.definition"
                        && fact.span() == span(&fixture, expected.name_span)
                        && fact.parent() == Some(native.local_id())
                })
                .collect::<Vec<_>>();
            assert_eq!(names.len(), 1, "one actual Variable own generic Definition");
            let (site, variable) = definition(
                &fixture,
                &output,
                expected.name,
                EntityKind::Variable,
                expected.name_span,
                expected.full,
            );
            assert_eq!(site.syntax_kind, "typescript.identifier.definition");
            let Some(ContainerRef::Entity(owner_id)) = variable.container else {
                panic!("written Variable has an actual materialized Entity container")
            };
            let owner = output
                .document()
                .entities
                .iter()
                .find(|entity| entity.id == owner_id)
                .unwrap();
            let owner_source = owner.evidence.source.as_ref().unwrap();
            source(
                owner_source,
                &fixture,
                (
                    usize::try_from(owner_source.span().start_byte()).unwrap(),
                    usize::try_from(owner_source.span().end_byte()).unwrap(),
                ),
            );
            let mut ancestor = native.parent();
            let mut visited = BTreeSet::new();
            let mut owner_matches = 0;
            while let Some(id) = ancestor {
                assert!(visited.insert(id), "native owner ancestry is acyclic");
                assert!(visited.len() <= MAX_SYNTAX_DEPTH);
                let fact = parsed
                    .facts()
                    .iter()
                    .find(|fact| fact.local_id() == id)
                    .unwrap();
                if matches!(
                    fact.kind(),
                    SyntaxFactKind::Module | SyntaxFactKind::Declaration
                ) && fact.span() == owner_source.span()
                {
                    owner_matches += 1;
                }
                ancestor = fact.parent();
            }
            assert_eq!(
                owner_matches, 1,
                "actual Variable container is a captured native ancestor"
            );
            owned(&fixture, &output, site, variable, owner_id, expected.full);
            assert!(
                variables.insert(variable.id),
                "all five written Variables have distinct identities"
            );
        }
        frames.push((info, fixture, parsed, output));
    }
    // All five real declarators and their own Definitions precede any missing Field.
    assert_eq!(variables.len(), 5);
    let mut identities = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    let mut sites = 0;
    for index in [1, 0, 2, 3] {
        let (info, fixture, parsed, output) = &frames[index];
        for expected in info.variables {
            let (_, variable) = definition(
                fixture,
                output,
                expected.name,
                EntityKind::Variable,
                expected.name_span,
                expected.full,
            );
            let native_variable = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.variable.declaration"
                        && fact.span() == span(fixture, expected.full)
                })
                .collect::<Vec<_>>();
            assert_eq!(native_variable.len(), 1);
            for property in expected.properties {
                let (site, field) = definition(
                    fixture,
                    output,
                    property.name,
                    EntityKind::Field,
                    property.name_span,
                    property.full,
                );
                owned(fixture, output, site, field, variable.id, property.full);
                assert!(
                    identities.insert(field.id),
                    "each actual Variable/name has its own Field"
                );
                assert!(
                    definitions.insert(site.id),
                    "each written Field Definition has a distinct FactId"
                );
                sites += 1;
                let native = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == "typescript.field.declaration"
                            && fact.span() == span(fixture, property.full)
                            && fact.parent() == Some(native_variable[0].local_id())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    native.len(),
                    1,
                    "Field keeps its exact actual native Variable parent"
                );
                let names = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Occurrence
                            && fact.syntax_kind().as_str() == site.syntax_kind
                            && fact.span() == span(fixture, property.name_span)
                            && fact.parent() == Some(native[0].local_id())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    names.len(),
                    1,
                    "Field own name keeps native parent and lowered syntax"
                );
            }
        }
    }
    assert_eq!(sites, 8);
    assert_eq!(identities.len(), 8);
    assert_eq!(definitions.len(), 8);
    assert!(identities.is_disjoint(&variables));
}

struct WrittenVariableField<'a> {
    variable_name: &'a str,
    variable_text: &'a str,
    name: &'a str,
    property_text: &'a str,
}

fn native_fact<'a>(
    fixture: &Fixture,
    parsed: &'a ParseOutput,
    kind: SyntaxFactKind,
    label: &str,
    range: (usize, usize),
) -> &'a SyntaxFact {
    let matching = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == kind
                && fact.syntax_kind().as_str() == label
                && fact.span() == span(fixture, range)
        })
        .collect::<Vec<_>>();
    assert_eq!(matching.len(), 1, "one exact native {label}");
    matching[0]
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
    expected: &WrittenVariableField<'_>,
    utf16: bool,
) -> SymbolId {
    let variable_full = written_range(text, expected.variable_text);
    let start = variable_full.0 + expected.variable_text.find(expected.variable_name).unwrap();
    let (site, variable) = definition(
        fixture,
        output,
        expected.variable_name,
        EntityKind::Variable,
        physical_range(text, (start, start + expected.variable_name.len()), utf16),
        physical_range(text, variable_full, utf16),
    );
    assert_eq!(site.syntax_kind, "typescript.identifier.definition");
    let Some(ContainerRef::Entity(parent)) = variable.container else {
        panic!("real Variable has a materialized Entity container")
    };
    owned(
        fixture,
        output,
        site,
        variable,
        parent,
        physical_range(text, variable_full, utf16),
    );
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
        "typescript.variable_field.property_identifier.definition"
    );
    owned(fixture, output, site, field, variable.id, full);
    let parents = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.variable.declaration"
                && fact.span() == span(fixture, physical_range(text, variable_full, utf16))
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
fn variable_annotation_fields_keep_actual_scoped_owners() {
    original_variable_methods_keep_their_annotation_owners();
    let first = "obj: { readonly same?: number; direct: boolean } = { direct: true }";
    let second = "obj: { same: string }[] = []";
    let ambient = "ambient: { optional?: number }";
    let kept = "interface Kept { box: { oldInterface: boolean } }
class OldClass { box!: { oldClass: boolean } }
type OldAlias = { box: { oldAlias: boolean } };";
    for path in [
        "src/variable-annotation-fields.ts",
        "src/variable-annotation-fields.tsx",
    ] {
        let selected = control_case(path);
        let suffix = if path.ends_with(".tsx") {
            "const view = <div />;"
        } else {
            ""
        };
        let text = format!(
            "// \u{394}\u{1f642}
{{ const {first}; }}
{{ let {second}; }}
declare let {ambient};
{kept}
{suffix}
"
        );
        let tree = control_tree(&text, path.ends_with(".tsx"));
        assert!(!tree.root_node().has_error());
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let expected = [
            WrittenVariableField {
                variable_name: "obj",
                variable_text: first,
                name: "same",
                property_text: "readonly same?: number",
            },
            WrittenVariableField {
                variable_name: "obj",
                variable_text: first,
                name: "direct",
                property_text: "direct: boolean",
            },
            WrittenVariableField {
                variable_name: "obj",
                variable_text: second,
                name: "same",
                property_text: "same: string",
            },
            WrittenVariableField {
                variable_name: "ambient",
                variable_text: ambient,
                name: "optional",
                property_text: "optional?: number",
            },
        ];
        let mut ids = Vec::new();
        let mut owners = BTreeSet::new();
        for field in &expected {
            let id = control_field(&fixture, &parsed, &output, &text, field, false);
            assert!(!ids.contains(&id));
            ids.push(id);
            let range = written_range(&text, field.variable_text);
            let at = range.0 + field.variable_text.find(field.variable_name).unwrap();
            let (_, owner) = definition(
                &fixture,
                &output,
                field.variable_name,
                EntityKind::Variable,
                (at, at + field.variable_name.len()),
                range,
            );
            owners.insert(owner.id);
            let property = node(
                &tree,
                written_range(&text, field.property_text),
                "property_signature",
            );
            let body = property.parent().unwrap();
            assert_eq!(body.kind(), "object_type");
            let value = if field.variable_text == second {
                let array = body.parent().unwrap();
                assert_eq!(array.kind(), "array_type");
                assert_eq!(array.named_child(0), Some(body));
                assert_eq!(&text[body.end_byte()..array.end_byte()], "[]");
                array
            } else {
                body
            };
            let annotation = value.parent().unwrap();
            assert_eq!(annotation.kind(), "type_annotation");
            let variable = node(&tree, range, "variable_declarator");
            assert_eq!(annotation.parent(), Some(variable));
            assert_eq!(variable.child_by_field_name("type"), Some(annotation));
            let body_range = (body.start_byte(), body.end_byte());
            assert!(
                !parsed
                    .facts()
                    .iter()
                    .any(|fact| fact.kind() == SyntaxFactKind::Scope
                        && fact.span() == span(&fixture, body_range))
            );
            assert!(!output.document().entities.iter().any(|entity| {
                entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span() == span(&fixture, body_range))
            }));
        }
        assert_eq!(
            owners.len(),
            3,
            "distinct explicit obj scopes keep distinct actual Variables"
        );
        for (name, kind, owner_text, outer_text, inner, property, marker, outer_marker) in [
            (
                "Kept",
                EntityKind::Interface,
                "interface Kept { box: { oldInterface: boolean } }",
                "box: { oldInterface: boolean }",
                "oldInterface",
                "oldInterface: boolean",
                "typescript.interface_field.property_identifier.definition",
                "typescript.property_identifier.definition",
            ),
            (
                "OldClass",
                EntityKind::Class,
                "class OldClass { box!: { oldClass: boolean } }",
                "box!: { oldClass: boolean }",
                "oldClass",
                "oldClass: boolean",
                "typescript.class_field.property_identifier.definition",
                "typescript.property_identifier.definition",
            ),
            (
                "OldAlias",
                EntityKind::TypeAlias,
                "type OldAlias = { box: { oldAlias: boolean } };",
                "box: { oldAlias: boolean }",
                "oldAlias",
                "oldAlias: boolean",
                "typescript.alias_field.property_identifier.definition",
                "typescript.type_alias.property_identifier.definition",
            ),
        ] {
            let full = written_range(&text, owner_text);
            let start = full.0 + owner_text.find(name).unwrap();
            let (_, owner) = definition(
                &fixture,
                &output,
                name,
                kind,
                (start, start + name.len()),
                full,
            );
            let full = written_range(&text, outer_text);
            let (site, outer) = definition(
                &fixture,
                &output,
                "box",
                EntityKind::Field,
                (full.0, full.0 + 3),
                full,
            );
            assert_eq!(site.syntax_kind, outer_marker);
            owned(&fixture, &output, site, outer, owner.id, full);
            let full = written_range(&text, property);
            let (site, field) = definition(
                &fixture,
                &output,
                inner,
                EntityKind::Field,
                (full.0, full.0 + inner.len()),
                full,
            );
            assert_eq!(site.syntax_kind, marker);
            owned(&fixture, &output, site, field, outer.id, full);
        }
        let changed_first = first.replace("number", "string");
        let changed = text.replacen(first, &changed_first, 1);
        let changed = format!(
            "// prefix
{changed}"
        );
        let next = Fixture::new(selected, changed.as_bytes());
        let (parsed, output) = control_frame(&next, selected);
        for (index, field) in expected.iter().enumerate() {
            let current = WrittenVariableField {
                variable_text: if field.variable_text == first {
                    &changed_first
                } else {
                    field.variable_text
                },
                property_text: if index == 0 {
                    "readonly same?: string"
                } else {
                    field.property_text
                },
                ..*field
            };
            assert_eq!(
                control_field(&next, &parsed, &output, &changed, &current, false),
                ids[index],
                "type edits and source prefixes preserve actual owner/name identity"
            );
        }
    }
}

fn original_variable_methods_keep_their_annotation_owners() {
    let info = &ORIGINALS[1];
    let text = std::str::from_utf8(info.bytes).unwrap();
    let fixture = Fixture::new(case(info), info.bytes);
    let (parsed, output) = frame(&fixture, info);
    let expected = &info.variables[0];
    let (_, variable) = definition(
        &fixture,
        &output,
        expected.name,
        EntityKind::Variable,
        expected.name_span,
        expected.full,
    );
    let property = &expected.properties[0];
    let (field_site, field) = definition(
        &fixture,
        &output,
        property.name,
        EntityKind::Field,
        property.name_span,
        property.full,
    );
    owned(
        &fixture,
        &output,
        field_site,
        field,
        variable.id,
        property.full,
    );
    let shape = |body| {
        let owners = output
            .document()
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Struct
                    && entity.canonical_name == "<type-literal>"
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span() == span(&fixture, body))
            })
            .collect::<Vec<_>>();
        let [owner] = owners.as_slice() else {
            panic!("one written annotation shape at {body:?}");
        };
        assert!(owner.flags.contains(&rootlight_ir::EntityFlag::Synthetic));
        assert_eq!(
            owner.container,
            Some(ContainerRef::File(fixture.snapshot.file()))
        );
        owner.id
    };
    for (name, written, body) in [
        (
            "count",
            "count(): number",
            written_range(text, "{\r\n      count(): number\r\n    }"),
        ),
        (
            "addMatchers",
            "addMatchers(matchers: any): void",
            expected.body,
        ),
    ] {
        let full = written_range(text, written);
        let name_span = (full.0, full.0 + name.len());
        let (site, method) =
            definition(&fixture, &output, name, EntityKind::Method, name_span, full);
        owned(&fixture, &output, site, method, shape(body), full);
        let declaration = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.method_signature.declaration",
            full,
        );
        let name = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
        let witness = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Signature,
            "typescript.source_shape_method_owner.signature",
            full,
        );
        let body_fact = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Signature,
            "typescript.source_type_shape.signature",
            body,
        );
        assert_eq!(witness.parent(), Some(body_fact.local_id()));
    }
    let return_body = written_range(
        text,
        "{\r\n    (...args: any[]): any\r\n    calls: {\r\n      count(): number\r\n    }\r\n  }",
    );
    let calls = written_range(text, "calls: {\r\n      count(): number\r\n    }");
    let (site, field) = definition(
        &fixture,
        &output,
        "calls",
        EntityKind::Field,
        (calls.0, calls.0 + 5),
        calls,
    );
    owned(&fixture, &output, site, field, shape(return_body), calls);
}

fn refused_variable_annotations() {
    // The arrow's existing Variable and lambda Scope keep the named Parameter distinct.
    {
        let text = "const wrong = (arg: { hidden: string }) => arg;";
        let selected = control_case("src/direct-arrow-parameter-compatibility.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let parameter = written_range(text, "arg: { hidden: string }");
        let name = (parameter.0, parameter.0 + 3);
        let declaration = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.parameter.declaration",
            name,
        );
        let metadata = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Signature,
            "typescript.parameter_field_owner.signature",
            parameter,
        );
        assert_eq!(metadata.parent(), declaration.parent());
        let arrow = written_range(text, "(arg: { hidden: string }) => arg");
        let scope = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Scope,
            "typescript.lambda.scope",
            arrow,
        );
        assert_eq!(declaration.parent(), Some(scope.local_id()));
        let variable_name = written_range(text, "wrong");
        let variable_full = (variable_name.0, text.len() - 1);
        let (_, variable) = definition(
            &fixture,
            &output,
            "wrong",
            EntityKind::Variable,
            variable_name,
            variable_full,
        );
        let variable_declaration = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.variable.declaration",
            variable_full,
        );
        assert_eq!(scope.parent(), Some(variable_declaration.local_id()));
        let (site, entity) =
            definition(&fixture, &output, "arg", EntityKind::Parameter, name, name);
        assert_eq!(site.syntax_kind, "typescript.identifier.definition");
        owned(&fixture, &output, site, entity, variable.id, name);
        let full = written_range(text, "hidden: string");
        let (site, field) = definition(
            &fixture,
            &output,
            "hidden",
            EntityKind::Field,
            (full.0, full.0 + 6),
            full,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.parameter_field.property_identifier.definition"
        );
        owned(&fixture, &output, site, field, entity.id, full);
        let child = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            full,
        );
        assert_eq!(child.parent(), metadata.parent());
        let field_name = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            (full.0, full.0 + 6),
        );
        assert_eq!(field_name.parent(), Some(child.local_id()));
        let wrapped = "const wrong = (arg: { hidden: string }[]) => arg;";
        let tree = control_tree(wrapped, false);
        assert!(!tree.root_node().has_error());
        let property = node(
            &tree,
            written_range(wrapped, "hidden: string"),
            "property_signature",
        );
        let object = property.parent().unwrap();
        assert_eq!(object.kind(), "object_type");
        assert_eq!(object.parent().unwrap().kind(), "array_type");
    }
    // A direct Parameter annotation retains that Parameter, not the surrounding Function.
    {
        let text = "function wrong(arg: { hidden: string }) {}";
        let selected = control_case("src/direct-parameter-compatibility.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let parameter = written_range(text, "arg: { hidden: string }");
        let name = (parameter.0, parameter.0 + 3);
        let declaration = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.parameter.declaration",
            name,
        );
        let metadata = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Signature,
            "typescript.parameter_field_owner.signature",
            parameter,
        );
        assert_eq!(metadata.parent(), declaration.parent());
        let (site, entity) =
            definition(&fixture, &output, "arg", EntityKind::Parameter, name, name);
        assert_eq!(site.syntax_kind, "typescript.identifier.definition");
        let function_name = written_range(text, "wrong");
        let function_full = (text.find("function").unwrap(), text.len());
        let (_, function) = definition(
            &fixture,
            &output,
            "wrong",
            EntityKind::Function,
            function_name,
            function_full,
        );
        owned(&fixture, &output, site, entity, function.id, name);
        let native_function = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.function.declaration",
            function_full,
        );
        assert_eq!(declaration.parent(), Some(native_function.local_id()));
        let full = written_range(text, "hidden: string");
        let (site, field) = definition(
            &fixture,
            &output,
            "hidden",
            EntityKind::Field,
            (full.0, full.0 + 6),
            full,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.parameter_field.property_identifier.definition"
        );
        owned(&fixture, &output, site, field, entity.id, full);
        let child = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            full,
        );
        assert_eq!(child.parent(), metadata.parent());
        let name = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            (full.0, full.0 + 6),
        );
        assert_eq!(name.parent(), Some(child.local_id()));
        let wrapped = "function wrong(arg: { hidden: string }[]) {}";
        let tree = control_tree(wrapped, false);
        assert!(!tree.root_node().has_error());
        let property = node(
            &tree,
            written_range(wrapped, "hidden: string"),
            "property_signature",
        );
        let object = property.parent().unwrap();
        assert_eq!(object.kind(), "object_type");
        assert_eq!(object.parent().unwrap().kind(), "array_type");
    }
    let healthy = "healthy: { retained: boolean } = { retained: true }";
    for (refused, recovery, opaque_count) in [
        ("declare let wrong: { hidden: string }[][];", false, 1),
        ("declare let wrong: Array<{ hidden: string }>;", false, 1),
        ("declare let wrong: ({ hidden: string });", false, 0),
        (
            "declare let wrong: readonly { hidden: string }[];",
            false,
            0,
        ),
        ("declare let wrong: { hidden: string } | null;", false, 1),
        ("declare let wrong: { hidden: string } & Other;", false, 1),
        ("declare let wrong: [{ hidden: string }];", false, 1),
        (
            "declare let wrong: { deeper: { hidden: string } };",
            false,
            1,
        ),
        ("function wrong(arg: { hidden: string }[]) {}", false, 1),
        (
            "const wrong = (arg: { hidden: string }[]) => arg;",
            false,
            1,
        ),
        ("const { wrong }: { hidden: string } = source;", false, 0),
        ("const wrong = { hidden: 'initializer' };", false, 0),
        (
            "declare const key: unique symbol; declare let wrong: { [key]: string; 'hidden': string };",
            false,
            0,
        ),
        ("declare let wrong: { hidden: ; };", true, 0),
    ] {
        let text = format!(
            "const {healthy};
{refused}
"
        );
        let tree = control_tree(&text, false);
        assert_eq!(tree.root_node().has_error(), recovery, "{refused}");
        if !recovery && refused.contains("hidden: string") {
            let written = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            let body = written.parent().unwrap();
            assert_eq!(body.kind(), "object_type");
            let value = if body
                .parent()
                .is_some_and(|parent| parent.kind() == "array_type")
            {
                body.parent().unwrap()
            } else {
                body
            };
            let exact = value.parent().is_some_and(|annotation| {
                annotation.kind() == "type_annotation"
                    && annotation.parent().is_some_and(|owner| {
                        owner.kind() == "variable_declarator"
                            && owner.child_by_field_name("type") == Some(annotation)
                            && owner
                                .child_by_field_name("name")
                                .is_some_and(|name| name.kind() == "identifier")
                    })
            });
            assert!(
                !exact,
                "unsupported geometry cannot supply the direct Variable certificate"
            );
        }
        let selected = control_case("src/refused-variable-annotations.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenVariableField {
                variable_name: "healthy",
                variable_text: healthy,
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
            opaque_count,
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
    for (refused, escaped) in [
        (
            "declare let wrong: { hidden: string; hidden: number; unique: boolean };",
            false,
        ),
        (
            r"declare let wrong: { foo: string; f\u006fo: number; unrelated: boolean };",
            true,
        ),
    ] {
        let text = format!(
            "const {healthy};
{refused}
"
        );
        let tree = control_tree(&text, false);
        assert!(!tree.root_node().has_error());
        let selected = control_case("src/ambiguous-variable-annotations.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && matches!(
                        entity.canonical_name.as_str(),
                        "hidden" | "foo" | "unrelated"
                    ))
        );
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenVariableField {
                variable_name: "healthy",
                variable_text: healthy,
                name: "retained",
                property_text: "retained: boolean",
            },
            false,
        );
        if !escaped {
            control_field(
                &fixture,
                &parsed,
                &output,
                &text,
                &WrittenVariableField {
                    variable_name: "wrong",
                    variable_text: "wrong: { hidden: string; hidden: number; unique: boolean }",
                    name: "unique",
                    property_text: "unique: boolean",
                },
                false,
            );
        }
    }
}

#[test]
fn variable_annotation_fields_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxFact, SyntaxKindLabel, testkit::MockParseProvider};
    refused_variable_annotations();
    let owner_text = "owner: { inside: string }";
    let healthy = "healthy: { retained: boolean }";
    let text = format!("declare let {owner_text}; declare let {healthy};");
    let selected = control_case("src/retained-variable-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    control_field(
        &fixture,
        &parsed,
        &output,
        &text,
        &WrittenVariableField {
            variable_name: "owner",
            variable_text: owner_text,
            name: "inside",
            property_text: "inside: string",
        },
        false,
    );
    let owner_name = written_range(&text, "owner");
    let original = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.identifier.definition"
                && fact.span() == span(&fixture, owner_name)
        })
        .unwrap();
    let native = provider();
    let budget = limits();
    for mode in [
        "missing",
        "conflicting",
        "unavailable",
        "wrong-label",
        "wrong-kind",
        "unmaterialized",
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
                    span(&fixture, written_range(&text, "inside")),
                    original.depth(),
                    original.syntax_kind().clone(),
                ));
            }
            "unavailable" => {
                let range = (owner_name.1, owner_name.1 + 3);
                assert_eq!(&text[range.0..range.1], ": {");
                let replacement = replace(span(&fixture, range), original.syntax_kind().clone());
                assert!(
                    rootlight_adapter_sdk::structural_captured_name_for_fact(
                        "typescript",
                        &replacement,
                        &text[range.0..range.1],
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
                    SyntaxKindLabel::new("typescript.property_identifier.definition").unwrap(),
                );
            }
            "wrong-kind" | "unmaterialized" => {
                let owner = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == original.parent().unwrap())
                    .unwrap();
                let label = if mode == "wrong-kind" {
                    "typescript.function.declaration"
                } else {
                    "typescript.unavailable.declaration"
                };
                *owner = SyntaxFact::new(
                    owner.local_id(),
                    owner.parent(),
                    owner.kind(),
                    owner.span(),
                    owner.depth(),
                    SyntaxKindLabel::new(label).unwrap(),
                );
                if mode == "unmaterialized" {
                    assert!(rootlight_adapter_sdk::structural_entity_kind(owner).is_none());
                }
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
        assert!(!refused.document().entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside"), "{mode}: missing Variable cannot donate an ancestor");
        assert!(
            !refused
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition
                    && site.source.span() == span(&fixture, written_range(&text, "inside"))
                    && matches!(site.target, OccurrenceTarget::Resolved { .. })),
            "{mode}"
        );
        assert!(
            refused
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.source.span() == span(&fixture, written_range(&text, "inside: string"))),
            "{mode}: child remains accounted"
        );
        if mode == "unmaterialized" {
            assert!(!refused.document().entities.iter().any(|entity| {
                entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span() == span(&fixture, written_range(&text, owner_text)))
            }));
        }
        if mode == "wrong-label" {
            let (site, _) = definition(
                &fixture,
                &refused,
                "owner",
                EntityKind::Variable,
                owner_name,
                written_range(&text, owner_text),
            );
            assert_eq!(
                site.syntax_kind,
                "typescript.property_identifier.definition"
            );
        }
        control_field(
            &fixture,
            &parsed,
            &refused,
            &text,
            &WrittenVariableField {
                variable_name: "healthy",
                variable_text: healthy,
                name: "retained",
                property_text: "retained: boolean",
            },
            false,
        );
    }
}

#[test]
fn variable_annotation_fields_rebind_encoded_sources_at_exact_quota() {
    let variable = "encoded: { readonly \u{3bb}?: string; other: number }[] = []";
    let text = format!("// \u{394}\u{1f642}\r\nlet {variable};\r\n");
    let expected = WrittenVariableField {
        variable_name: "encoded",
        variable_text: variable,
        name: "\u{3bb}",
        property_text: "readonly \u{3bb}?: string",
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
        let selected = control_case("src/encoded-variable-annotation-fields.ts");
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
