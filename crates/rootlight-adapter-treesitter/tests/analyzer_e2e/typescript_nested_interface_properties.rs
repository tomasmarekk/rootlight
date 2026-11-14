//! Written nested properties retain the actual Interface Field that owns their type annotation.
//! Every whole original and existing owner is certified before the missing-field probe.
use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFactKind, execute_parse};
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
}
struct OuterField {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    annotation: (usize, usize),
    body: (usize, usize),
    properties: &'static [Property],
}
struct Interface {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    body: (usize, usize),
    local: bool,
    fields: &'static [OuterField],
}
struct Original {
    path: &'static str,
    bytes: &'static [u8],
    length: usize,
    crlf_pairs: usize,
    interfaces: &'static [Interface],
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "src/types/vnode.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_nested_interface_properties/src/types/vnode.ts"
        ),
        length: 2794,
        crlf_pairs: 127,
        interfaces: &[Interface {
            name: "VNodeData",
            name_span: (1571, 1580),
            full: (1561, 2466),
            body: (1581, 2466),
            local: false,
            fields: &[
                OuterField {
                    name: "inlineTemplate",
                    name_span: (2192, 2206),
                    full: (2192, 2275),
                    annotation: (2207, 2275),
                    body: (2209, 2275),
                    properties: &[
                        Property {
                            name: "render",
                            name_span: (2216, 2222),
                            full: (2216, 2232),
                        },
                        Property {
                            name: "staticRenderFns",
                            name_span: (2238, 2253),
                            full: (2238, 2270),
                        },
                    ],
                },
                OuterField {
                    name: "model",
                    name_span: (2385, 2390),
                    full: (2385, 2439),
                    annotation: (2391, 2439),
                    body: (2393, 2439),
                    properties: &[
                        Property {
                            name: "value",
                            name_span: (2400, 2405),
                            full: (2400, 2410),
                        },
                        Property {
                            name: "callback",
                            name_span: (2416, 2424),
                            full: (2416, 2434),
                        },
                    ],
                },
            ],
        }],
    },
    Original {
        path: "packages/template-compiler/types/index.d.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_nested_interface_properties/packages/template-compiler/types/index.d.ts"
        ),
        length: 5430,
        crlf_pairs: 247,
        interfaces: &[Interface {
            name: "ASTElement",
            name_span: (2157, 2167),
            full: (2147, 3667),
            body: (2168, 3667),
            local: false,
            fields: &[OuterField {
                name: "model",
                name_span: (3335, 3340),
                full: (3335, 3414),
                annotation: (3341, 3414),
                body: (3343, 3414),
                properties: &[
                    Property {
                        name: "value",
                        name_span: (3350, 3355),
                        full: (3350, 3363),
                    },
                    Property {
                        name: "callback",
                        name_span: (3369, 3377),
                        full: (3369, 3385),
                    },
                    Property {
                        name: "expression",
                        name_span: (3391, 3401),
                        full: (3391, 3409),
                    },
                ],
            }],
        }],
    },
    Original {
        path: "types/options.d.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_nested_interface_properties/types/options.d.ts"
        ),
        length: 9418,
        crlf_pairs: 349,
        interfaces: &[
            Interface {
                name: "ComponentOptions",
                name_span: (4648, 4664),
                full: (4638, 6977),
                body: (4996, 6977),
                local: false,
                fields: &[OuterField {
                    name: "model",
                    name_span: (6568, 6573),
                    full: (6568, 6621),
                    annotation: (6574, 6621),
                    body: (6576, 6621),
                    properties: &[
                        Property {
                            name: "prop",
                            name_span: (6583, 6587),
                            full: (6583, 6596),
                        },
                        Property {
                            name: "event",
                            name_span: (6602, 6607),
                            full: (6602, 6616),
                        },
                    ],
                }],
            },
            Interface {
                name: "FunctionalComponentOptions",
                name_span: (6998, 7024),
                full: (6988, 7364),
                body: (7091, 7364),
                local: false,
                fields: &[OuterField {
                    name: "model",
                    name_span: (7133, 7138),
                    full: (7133, 7186),
                    annotation: (7139, 7186),
                    body: (7141, 7186),
                    properties: &[
                        Property {
                            name: "prop",
                            name_span: (7148, 7152),
                            full: (7148, 7161),
                        },
                        Property {
                            name: "event",
                            name_span: (7167, 7172),
                            full: (7167, 7181),
                        },
                    ],
                }],
            },
        ],
    },
    Original {
        path: "types/test/v3/define-component-test.tsx",
        bytes: include_bytes!(
            "../fixtures/typescript_nested_interface_properties/types/test/v3/define-component-test.tsx"
        ),
        length: 31512,
        crlf_pairs: 1227,
        interfaces: &[Interface {
            name: "ExpectedProps",
            name_span: (503, 516),
            full: (493, 1334),
            body: (517, 1334),
            local: true,
            fields: &[OuterField {
                name: "dd",
                name_span: (773, 775),
                full: (773, 785),
                annotation: (775, 785),
                body: (777, 785),
                properties: &[Property {
                    name: "n",
                    name_span: (779, 780),
                    full: (779, 783),
                }],
            }],
        }],
    },
    Original {
        path: "types/vnode.d.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_nested_interface_properties/types/vnode.d.ts"
        ),
        length: 2897,
        crlf_pairs: 117,
        interfaces: &[Interface {
            name: "VNodeData",
            name_span: (1962, 1971),
            full: (1952, 2660),
            body: (1972, 2660),
            local: false,
            fields: &[OuterField {
                name: "inlineTemplate",
                name_span: (2523, 2537),
                full: (2523, 2601),
                annotation: (2538, 2601),
                body: (2540, 2601),
                properties: &[
                    Property {
                        name: "render",
                        name_span: (2547, 2553),
                        full: (2547, 2563),
                    },
                    Property {
                        name: "staticRenderFns",
                        name_span: (2569, 2584),
                        full: (2569, 2596),
                    },
                ],
            }],
        }],
    },
];

fn selected(info: &Original) -> LanguageCase {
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
    assert!(info.bytes.len() <= 64 * 1024);
    let mut parser = Parser::new();
    let language = if info.path.ends_with(".tsx") {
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
    let mut found = tree
        .root_node()
        .named_descendant_for_byte_range(range.0, range.1)
        .unwrap();
    while found.kind() != kind {
        let parent = found
            .parent()
            .expect("exact native owner with the same written span");
        assert_eq!((parent.start_byte(), parent.end_byte()), range);
        found = parent;
    }
    assert_eq!((found.start_byte(), found.end_byte()), range);
    assert!(!found.has_error() && !found.is_missing() && !found.is_error());
    found
}

fn geometry(info: &Original) {
    assert_eq!(info.bytes.len(), info.length);
    assert_eq!(
        info.bytes
            .windows(2)
            .filter(|pair| *pair == b"\r\n")
            .count(),
        info.crlf_pairs
    );
    let tree = direct_tree(info);
    for expected in info.interfaces {
        let interface = node(&tree, expected.full, "interface_declaration");
        let name = node(&tree, expected.name_span, "type_identifier");
        let body = node(&tree, expected.body, "interface_body");
        assert_eq!(interface.child_by_field_name("name"), Some(name));
        assert_eq!(interface.child_by_field_name("body"), Some(body));
        assert_eq!(body.parent(), Some(interface));
        assert_eq!(&info.bytes[name.byte_range()], expected.name.as_bytes());
        let mut wrapper = interface.parent().unwrap();
        if expected.local {
            assert_eq!(wrapper.kind(), "statement_block");
            let arrow = wrapper.parent().unwrap();
            assert_eq!(arrow.kind(), "arrow_function");
            assert_eq!(arrow.child_by_field_name("body"), Some(wrapper));
        } else {
            if wrapper.kind() == "export_statement" {
                wrapper = wrapper.parent().unwrap();
            }
            assert_eq!(wrapper, tree.root_node());
        }
        for outer in expected.fields {
            let field = node(&tree, outer.full, "property_signature");
            let name = node(&tree, outer.name_span, "property_identifier");
            let annotation = node(&tree, outer.annotation, "type_annotation");
            let object = node(&tree, outer.body, "object_type");
            assert_eq!(field.parent(), Some(body));
            assert_eq!(field.child_by_field_name("name"), Some(name));
            assert_eq!(field.child_by_field_name("type"), Some(annotation));
            assert_eq!(annotation.parent(), Some(field));
            assert_eq!(annotation.named_child_count(), 1);
            assert_eq!(annotation.named_child(0), Some(object));
            assert_eq!(object.parent(), Some(annotation));
            assert_eq!(&info.bytes[name.byte_range()], outer.name.as_bytes());
            assert_eq!(object.child(0).unwrap().kind(), "{");
            let last = u32::try_from(object.child_count().checked_sub(1).unwrap()).unwrap();
            assert_eq!(object.child(last).unwrap().kind(), "}");
            for property in outer.properties {
                let inner = node(&tree, property.full, "property_signature");
                let name = node(&tree, property.name_span, "property_identifier");
                assert_eq!(inner.parent(), Some(object));
                assert_eq!(inner.child_by_field_name("name"), Some(name));
                assert_eq!(&info.bytes[name.byte_range()], property.name.as_bytes());
            }
        }
    }
}

fn frame(fixture: &Fixture, info: &Original) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, selected(info), &budget);
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    let output = execute_analysis(
        &analyzer(&native, selected(info)),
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
    assert_eq!(output.document().files[0].path, info.path);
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
    let entities = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.id == symbol)
        .collect::<Vec<_>>();
    assert_eq!(entities.len(), 1);
    let entity = entities[0];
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
    assert_eq!(site.enclosing, Some(parent));
    assert_eq!(entity.container, Some(ContainerRef::Entity(parent)));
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
    assert_eq!(
        edges.len(),
        1,
        "one exact native source-owned Contains relation"
    );
    source(edges[0].evidence.source.as_ref().unwrap(), fixture, full);
}

#[test]
fn original_interface_fields_own_all_written_nested_properties() {
    let mut frames = Vec::new();
    let mut interface_ids = BTreeSet::new();
    let mut outer_ids = BTreeSet::new();
    for info in ORIGINALS {
        geometry(info);
        let fixture = Fixture::new(selected(info), info.bytes);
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
        let module = modules[0].id;
        for interface in info.interfaces {
            let declarations = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.interface.declaration"
                        && fact.span() == span(&fixture, interface.full)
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
                        && fact.span() == span(&fixture, interface.name_span)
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
                interface.name,
                EntityKind::Interface,
                interface.name_span,
                interface.full,
            );
            assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
            owned(&fixture, &output, site, owner, module, interface.full);
            assert!(
                interface_ids.insert(owner.id),
                "each actual Interface owner is distinct"
            );
            for outer in interface.fields {
                let fields = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == "typescript.field.declaration"
                            && fact.span() == span(&fixture, outer.full)
                            && fact.parent() == Some(declarations[0].local_id())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    fields.len(),
                    1,
                    "existing exact outer Field with native Interface parent"
                );
                let names = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Occurrence
                            && fact.syntax_kind().as_str()
                                == "typescript.property_identifier.definition"
                            && fact.span() == span(&fixture, outer.name_span)
                            && fact.parent() == Some(fields[0].local_id())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(names.len(), 1, "existing exact outer Field name Definition");
                let (site, field) = definition(
                    &fixture,
                    &output,
                    outer.name,
                    EntityKind::Field,
                    outer.name_span,
                    outer.full,
                );
                assert_eq!(
                    site.syntax_kind,
                    "typescript.property_identifier.definition"
                );
                owned(&fixture, &output, site, field, owner.id, outer.full);
                assert!(
                    outer_ids.insert(field.id),
                    "each actual outer Field has its own identity"
                );
            }
        }
        frames.push((fixture, parsed, output));
    }

    // Prove every original and existing owner before requesting the missing family.
    assert_eq!(frames.len(), 5);
    assert_eq!(interface_ids.len(), 6);
    assert_eq!(outer_ids.len(), 7);
    let mut inner_ids = BTreeSet::new();
    let mut definition_ids = BTreeSet::new();
    let mut written = 0;
    for (info, (fixture, parsed, output)) in ORIGINALS.iter().zip(&frames) {
        for interface in info.interfaces {
            for outer in interface.fields {
                let (_, parent) = definition(
                    fixture,
                    output,
                    outer.name,
                    EntityKind::Field,
                    outer.name_span,
                    outer.full,
                );
                let declarations = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == "typescript.field.declaration"
                            && fact.span() == span(fixture, outer.full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(declarations.len(), 1);
                for expected in outer.properties {
                    let (site, field) = definition(
                        fixture,
                        output,
                        expected.name,
                        EntityKind::Field,
                        expected.name_span,
                        expected.full,
                    );
                    owned(fixture, output, site, field, parent.id, expected.full);
                    assert!(
                        inner_ids.insert(field.id),
                        "different actual outer/name groups stay distinct"
                    );
                    assert!(
                        definition_ids.insert(site.id),
                        "each written inner Definition has a distinct FactId"
                    );
                    let native = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                && fact.span() == span(fixture, expected.full)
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
                                && fact.span() == span(fixture, expected.name_span)
                                && fact.parent() == Some(native[0].local_id())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        names.len(),
                        1,
                        "inner name Definition retains its native declaration parent"
                    );
                    written += 1;
                }
                assert_eq!(
                    output
                        .document()
                        .entities
                        .iter()
                        .filter(|entity| {
                            entity.kind == EntityKind::Field
                                && entity.container == Some(ContainerRef::Entity(parent.id))
                        })
                        .count(),
                    outer.properties.len()
                );
            }
        }
    }
    assert_eq!(written, 14);
    assert_eq!(inner_ids.len(), 14);
    assert_eq!(definition_ids.len(), 14);
    assert!(inner_ids.is_disjoint(&outer_ids));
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
fn nested_interface_fields_keep_direct_written_owners() {
    let interface = "interface Shape<T> { readonly first?: { readonly value?: T; other: number }; second: { value: string } }";
    let other = "interface Other { first: { value: boolean } }";
    let local = "interface Local<T> { holder: { value: T } }";
    let fields = [
        WrittenField {
            interface_name: "Shape",
            interface_text: interface,
            outer_name: "first",
            outer_text: "readonly first?: { readonly value?: T; other: number }",
            name: "value",
            property_text: "readonly value?: T",
        },
        WrittenField {
            interface_name: "Shape",
            interface_text: interface,
            outer_name: "first",
            outer_text: "readonly first?: { readonly value?: T; other: number }",
            name: "other",
            property_text: "other: number",
        },
        WrittenField {
            interface_name: "Shape",
            interface_text: interface,
            outer_name: "second",
            outer_text: "second: { value: string }",
            name: "value",
            property_text: "value: string",
        },
        WrittenField {
            interface_name: "Other",
            interface_text: other,
            outer_name: "first",
            outer_text: "first: { value: boolean }",
            name: "value",
            property_text: "value: boolean",
        },
        WrittenField {
            interface_name: "Local",
            interface_text: local,
            outer_name: "holder",
            outer_text: "holder: { value: T }",
            name: "value",
            property_text: "value: T",
        },
    ];
    for path in ["src/nested-fields.ts", "src/nested-fields.tsx"] {
        let selected = control_case(path);
        let text =
            format!("export {interface}\n{other}\ndescribe('scope', () => {{ {local} }});\n");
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
            fields.len(),
            "same inner names under different actual owners stay distinct"
        );
        for property in fields.iter() {
            let member = node(
                &tree,
                written_range(&text, property.property_text),
                "property_signature",
            );
            let body = member.parent().unwrap();
            assert_eq!(body.kind(), "object_type");
            assert_eq!(body.parent().unwrap().kind(), "type_annotation");
            let full = (body.start_byte(), body.end_byte());
            assert!(
                !parsed
                    .facts()
                    .iter()
                    .any(|fact| fact.kind() == SyntaxFactKind::Scope
                        && fact.span() == span(&fixture, full))
            );
            assert!(
                !output.document().entities.iter().any(|entity| entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span() == span(&fixture, full))),
                "no anonymous object entity is invented"
            );
        }
        let changed_interface = interface.replace("other: number", "other: string");
        let changed_text = format!(
            "// \u{394}\u{1f642}\nexport {changed_interface}\n{other}\ndescribe('scope', () => {{ {local} }});\n"
        );
        let changed = Fixture::new(selected, changed_text.as_bytes());
        let (parsed, output) = control_frame(&changed, selected);
        for (index, field) in fields.iter().take(3).enumerate() {
            let changed_field = WrittenField {
                interface_text: &changed_interface,
                outer_text: if field.outer_name == "first" {
                    "readonly first?: { readonly value?: T; other: string }"
                } else {
                    field.outer_text
                },
                property_text: if field.name == "other" {
                    "other: string"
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
                "source prefixes and property types do not enter inner Field IDs"
            );
        }
    }
}

#[test]
fn nested_interface_fields_refuse_unproved_annotations_and_names() {
    let supported = "interface Written { callback: () => { hidden: string } }";
    let text = format!("{supported}\n");
    let tree = control_tree(&text, false);
    assert!(!tree.root_node().has_error());
    let interface_full = written_range(&text, supported);
    let outer_full = written_range(&text, "callback: () => { hidden: string }");
    let lambda_full = written_range(&text, "() => { hidden: string }");
    let inner_full = written_range(&text, "hidden: string");
    let native_interface = node(&tree, interface_full, "interface_declaration");
    let native_outer = node(&tree, outer_full, "property_signature");
    let native_lambda = node(&tree, lambda_full, "function_type");
    let native_inner = node(&tree, inner_full, "property_signature");
    assert_eq!(
        native_outer.parent(),
        native_interface.child_by_field_name("body")
    );
    assert_eq!(
        native_lambda.parent(),
        native_outer.child_by_field_name("type")
    );
    assert_eq!(
        native_inner.parent(),
        native_lambda.child_by_field_name("return_type")
    );
    let selected = control_case("src/supported-interface-field-return.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    let interface_name = written_range(&text, "Written");
    let (site, interface) = definition(
        &fixture,
        &output,
        "Written",
        EntityKind::Interface,
        interface_name,
        interface_full,
    );
    assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
    let Some(ContainerRef::Entity(module)) = interface.container else {
        panic!("actual Interface container")
    };
    owned(&fixture, &output, site, interface, module, interface_full);
    let outer_name = (outer_full.0, outer_full.0 + "callback".len());
    let (site, outer) = definition(
        &fixture,
        &output,
        "callback",
        EntityKind::Field,
        outer_name,
        outer_full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    owned(&fixture, &output, site, outer, interface.id, outer_full);
    let (site, inner) = definition(
        &fixture,
        &output,
        "hidden",
        EntityKind::Field,
        (inner_full.0, inner_full.0 + "hidden".len()),
        inner_full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.interface_field.property_identifier.definition"
    );
    owned(&fixture, &output, site, inner, outer.id, inner_full);
    let exact_fact = |kind, label: &str, full| {
        let matching = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == kind
                    && fact.syntax_kind().as_str() == label
                    && fact.span() == span(&fixture, full)
            })
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1);
        matching[0]
    };
    let native_interface = exact_fact(
        SyntaxFactKind::Declaration,
        "typescript.interface.declaration",
        interface_full,
    );
    let native_outer = exact_fact(
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        outer_full,
    );
    let native_lambda = exact_fact(
        SyntaxFactKind::Scope,
        "typescript.lambda.scope",
        lambda_full,
    );
    let native_inner = exact_fact(
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        inner_full,
    );
    assert_eq!(native_outer.parent(), Some(native_interface.local_id()));
    assert_eq!(native_lambda.parent(), Some(native_outer.local_id()));
    assert_eq!(native_inner.parent(), Some(native_lambda.local_id()));

    {
        let text = "interface WrittenUnion { box: { hidden: string } | null }";
        let tree = control_tree(text, false);
        assert!(!tree.root_node().has_error());
        let interface_full = (0, text.len());
        let outer_full = written_range(text, "box: { hidden: string } | null");
        let inner_full = written_range(text, "hidden: string");
        let native_interface = node(&tree, interface_full, "interface_declaration");
        let native_outer = node(&tree, outer_full, "property_signature");
        let native_inner = node(&tree, inner_full, "property_signature");
        let object = native_inner.parent().unwrap();
        assert_eq!(object.kind(), "object_type");
        let union = object.parent().unwrap();
        assert_eq!(union.kind(), "union_type");
        assert_eq!(union.named_child(0), Some(object));
        assert_eq!(union.parent(), native_outer.child_by_field_name("type"));
        assert_eq!(
            native_outer.parent(),
            native_interface.child_by_field_name("body")
        );
        let selected = control_case("src/supported-interface-field-union.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        control_field(
            &fixture,
            &parsed,
            &output,
            text,
            &WrittenField {
                interface_name: "WrittenUnion",
                interface_text: text,
                outer_name: "box",
                outer_text: "box: { hidden: string } | null",
                name: "hidden",
                property_text: "hidden: string",
            },
            false,
        );
        let (site, interface) = definition(
            &fixture,
            &output,
            "WrittenUnion",
            EntityKind::Interface,
            written_range(text, "WrittenUnion"),
            interface_full,
        );
        assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
        let Some(ContainerRef::Entity(module)) = interface.container else {
            panic!("actual Interface Module container");
        };
        let module_record = output
            .document()
            .entities
            .iter()
            .find(|record| record.id == module)
            .unwrap();
        assert_eq!(module_record.kind, EntityKind::Module);
        assert_eq!(
            module_record.evidence.source.as_ref(),
            Some(&fixture.source)
        );
        owned(&fixture, &output, site, interface, module, interface_full);
        let native_interfaces = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.interface.declaration"
                    && fact.span() == span(&fixture, interface_full)
            })
            .collect::<Vec<_>>();
        assert_eq!(native_interfaces.len(), 1);
        let native_outers = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span() == span(&fixture, outer_full)
            })
            .collect::<Vec<_>>();
        assert_eq!(native_outers.len(), 1);
        assert_eq!(
            native_outers[0].parent(),
            Some(native_interfaces[0].local_id())
        );
    }

    let healthy = "interface Healthy { box: { retained: number } }";
    for (refused, recovery, opaque_members) in [
        (
            "interface Wrong { box: Array<{ hidden: string }> }",
            false,
            1,
        ),
        ("interface Wrong { box: ({ hidden: string }) }", false, 0),
        (
            "interface Wrong { box: ({ hidden: string }) | null }",
            false,
            0,
        ),
        (
            "interface Wrong { box: { hidden: string } & Healthy }",
            false,
            1,
        ),
        (
            "interface Wrong<T> { box: T extends string ? { hidden: string } : never }",
            false,
            1,
        ),
        (
            "interface Wrong { box: () => ({ hidden: string }) }",
            false,
            0,
        ),
        (
            "interface Wrong { box: { deeper: { hidden: string } } }",
            false,
            1,
        ),
        (
            "interface Wrong { [key: string]: { hidden: string } }",
            false,
            0,
        ),
        (
            "declare const key: unique symbol; interface Wrong { [key]: { hidden: string } }",
            false,
            0,
        ),
        ("interface Wrong { 'box': { hidden: string } }", false, 0),
        (
            "type Wrong = { box: { hidden: string } } & Healthy;",
            false,
            1,
        ),
        (
            "const wrong: { box: { hidden: string } } = value;",
            false,
            1,
        ),
        ("interface Wrong { box: { hidden: ; } }", true, 0),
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
        if refused.starts_with("type Wrong =") {
            let inner = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            let annotation = inner.parent().unwrap().parent().unwrap();
            assert_eq!(annotation.kind(), "type_annotation");
            let outer = annotation.parent().unwrap();
            assert_eq!(outer.kind(), "property_signature");
            let name = outer.child_by_field_name("name").unwrap();
            assert_eq!(&text.as_bytes()[name.byte_range()], b"box");
            let value = outer.parent().unwrap().parent().unwrap();
            assert_eq!(value.kind(), "intersection_type");
            let alias = value.parent().unwrap();
            assert_eq!(alias.kind(), "type_alias_declaration");
            assert_eq!(alias.child_by_field_name("value"), Some(value));
        }

        if refused == "interface Wrong { box: ({ hidden: string }) | null }" {
            let inner = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            let object = inner.parent().unwrap();
            assert_eq!(object.kind(), "object_type");
            let wrapper = object.parent().unwrap();
            assert_eq!(wrapper.kind(), "parenthesized_type");
            let union = wrapper.parent().unwrap();
            assert_eq!(union.kind(), "union_type");
            let annotation = union.parent().unwrap();
            assert_eq!(annotation.kind(), "type_annotation");
            assert_eq!(
                annotation.parent().unwrap().child_by_field_name("type"),
                Some(annotation)
            );
        }
        if refused == "interface Wrong { box: () => ({ hidden: string }) }" {
            let inner = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            let wrapper = inner.parent().unwrap().parent().unwrap();
            assert_eq!(wrapper.kind(), "parenthesized_type");
            assert_eq!(
                wrapper.parent().unwrap().child_by_field_name("return_type"),
                Some(wrapper)
            );
        }
        let selected = control_case("src/refused-nested-fields.ts");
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
                outer_name: "box",
                outer_text: "box: { retained: number }",
                name: "retained",
                property_text: "retained: number",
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
    let class = "class Written { box!: { hidden: string } }";
    let text = format!("{healthy}\n{class}\n");
    let tree = control_tree(&text, false);
    assert!(!tree.root_node().has_error());
    let class_full = written_range(&text, class);
    let outer_full = written_range(&text, "box!: { hidden: string }");
    let inner_full = written_range(&text, "hidden: string");
    let native_class = node(&tree, class_full, "class_declaration");
    let native_outer = node(&tree, outer_full, "public_field_definition");
    let native_inner = node(&tree, inner_full, "property_signature");
    assert_eq!(
        native_outer.parent(),
        native_class.child_by_field_name("body")
    );
    assert_eq!(
        native_inner.parent().unwrap().parent(),
        native_outer.child_by_field_name("type")
    );
    let selected = control_case("src/supported-class-next-to-interface.ts");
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
            outer_name: "box",
            outer_text: "box: { retained: number }",
            name: "retained",
            property_text: "retained: number",
        },
        false,
    );
    let (class_site, class_entity) = definition(
        &fixture,
        &output,
        "Written",
        EntityKind::Class,
        written_range(&text, "Written"),
        class_full,
    );
    assert_eq!(
        class_site.syntax_kind,
        "typescript.type_identifier.definition"
    );
    let (outer_site, outer) = definition(
        &fixture,
        &output,
        "box",
        EntityKind::Field,
        (outer_full.0, outer_full.0 + "box".len()),
        outer_full,
    );
    assert_eq!(
        outer_site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    owned(
        &fixture,
        &output,
        outer_site,
        outer,
        class_entity.id,
        outer_full,
    );
    let (inner_site, inner) = definition(
        &fixture,
        &output,
        "hidden",
        EntityKind::Field,
        written_range(&text, "hidden"),
        inner_full,
    );
    assert_eq!(
        inner_site.syntax_kind,
        "typescript.class_field.property_identifier.definition"
    );
    owned(&fixture, &output, inner_site, inner, outer.id, inner_full);
    let native_declaration = |full, label| {
        let declarations = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == label
                    && fact.span() == span(&fixture, full)
            })
            .collect::<Vec<_>>();
        assert_eq!(declarations.len(), 1);
        declarations[0]
    };
    let class_declaration = native_declaration(class_full, "typescript.class.declaration");
    let outer_declaration = native_declaration(outer_full, "typescript.field.declaration");
    let inner_declaration = native_declaration(inner_full, "typescript.field.declaration");
    assert_eq!(
        outer_declaration.parent(),
        Some(class_declaration.local_id())
    );
    assert_eq!(
        inner_declaration.parent(),
        Some(outer_declaration.local_id())
    );
    for refused in [
        "interface Repeated { box: { hidden: string }; box: { hidden: number }; safe: { unique: boolean } }",
        "interface Repeated { box: { hidden: string; hidden: number; unique: boolean } }",
        r"interface Repeated { box: { foo: string; unrelated: number; f\u006fo: boolean } }",
        r"interface Repeated { box: { hidden: string }; b\u006fx: { other: number } }",
    ] {
        let tree = control_tree(refused, false);
        assert!(!tree.root_node().has_error());
        let selected = control_case("src/ambiguous-nested-fields.ts");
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
                "safe: { unique: boolean }"
            } else {
                "box: { hidden: string; hidden: number; unique: boolean }"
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
    for refused in [
        "declare const key: unique symbol; interface Wrong { box: { [key]: string } }",
        "interface Wrong { box: { 'hidden': string } }",
    ] {
        let tree = control_tree(refused, false);
        assert!(!tree.root_node().has_error());
        let selected = control_case("src/computed-nested-fields.ts");
        let fixture = Fixture::new(selected, refused.as_bytes());
        let (_, output) = control_frame(&fixture, selected);
        assert!(!output.document().occurrences.iter().any(|site| site.role
            == OccurrenceRole::Definition
            && site.syntax_kind == "typescript.interface_field.property_identifier.definition"));
    }
}

#[test]
fn nested_interface_fields_require_retained_outer_name_definitions() {
    use rootlight_adapter_sdk::{SyntaxFact, SyntaxKindLabel, testkit::MockParseProvider};
    let text = "interface Owners { box: { inside: string }; healthy: number }";
    let selected = control_case("src/retained-nested-owner.ts");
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
            outer_text: "box: { inside: string }",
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
    for mode in ["missing", "conflicting", "unavailable", "wrong-label"] {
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
            EntityKind::Interface,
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
                written_range(text, "box: { inside: string }"),
            );
            assert_eq!(site.syntax_kind, "typescript.identifier.definition");
            owned(
                &fixture,
                &refused,
                site,
                owner,
                interface.id,
                written_range(text, "box: { inside: string }"),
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
fn nested_interface_fields_rebind_encoded_sources_at_exact_quota() {
    let interface = "interface Encoded<T> { box?: { readonly \u{3bb}?: T; other: number } }";
    let text = format!("// \u{394}\u{1f642}\r\n{interface}\r\n");
    let expected = WrittenField {
        interface_name: "Encoded",
        interface_text: interface,
        outer_name: "box",
        outer_text: "box?: { readonly \u{3bb}?: T; other: number }",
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
        let selected = control_case("src/encoded-nested-fields.ts");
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
