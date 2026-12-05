//! Written union branches retain independent Fields and exact definition sites.
//! Whole source fixtures establish both the alias and each physical branch.
use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, OccurrenceRecord};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};
struct Property {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    body: (usize, usize),
    union_hops: usize,
}
struct Parameter {
    name: (usize, usize),
    full: (usize, usize),
    uses: &'static [(usize, usize)],
}
struct Original {
    path: &'static str,
    bytes: &'static [u8],
    length: usize,
    crlf_pairs: usize,
    name: &'static str,
    alias: (usize, usize),
    native_alias_end: Option<usize>,
    alias_name: (usize, usize),
    value: (usize, usize),
    local: bool,
    parameter: Option<Parameter>,
    sites: &'static [Property],
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "packages/server-renderer/src/render-context.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_union_type_properties/packages/server-renderer/src/render-context.ts"
        ),
        length: 3982,
        crlf_pairs: 134,
        name: "RenderState",
        alias: (123, 625),
        native_alias_end: None,
        alias_name: (128, 139),
        value: (145, 625),
        local: false,
        parameter: None,
        sites: &[
            Property {
                name: "type",
                name_span: (156, 160),
                full: (156, 171),
                body: (147, 275),
                union_hops: 4,
            },
            Property {
                name: "rendered",
                name_span: (179, 187),
                full: (179, 195),
                body: (147, 275),
                union_hops: 4,
            },
            Property {
                name: "total",
                name_span: (203, 208),
                full: (203, 216),
                body: (147, 275),
                union_hops: 4,
            },
            Property {
                name: "children",
                name_span: (224, 232),
                full: (224, 246),
                body: (147, 275),
                union_hops: 4,
            },
            Property {
                name: "endTag",
                name_span: (254, 260),
                full: (254, 268),
                body: (147, 275),
                union_hops: 4,
            },
            Property {
                name: "type",
                name_span: (290, 294),
                full: (290, 306),
                body: (281, 388),
                union_hops: 3,
            },
            Property {
                name: "rendered",
                name_span: (314, 322),
                full: (314, 330),
                body: (281, 388),
                union_hops: 3,
            },
            Property {
                name: "total",
                name_span: (338, 343),
                full: (338, 351),
                body: (281, 388),
                union_hops: 3,
            },
            Property {
                name: "children",
                name_span: (359, 367),
                full: (359, 381),
                body: (281, 388),
                union_hops: 3,
            },
            Property {
                name: "type",
                name_span: (403, 407),
                full: (403, 420),
                body: (394, 456),
                union_hops: 2,
            },
            Property {
                name: "prevActive",
                name_span: (428, 438),
                full: (428, 449),
                body: (394, 456),
                union_hops: 2,
            },
            Property {
                name: "type",
                name_span: (471, 475),
                full: (471, 497),
                body: (462, 625),
                union_hops: 1,
            },
            Property {
                name: "buffer",
                name_span: (505, 511),
                full: (505, 526),
                body: (462, 625),
                union_hops: 1,
            },
            Property {
                name: "bufferIndex",
                name_span: (534, 545),
                full: (534, 553),
                body: (462, 625),
                union_hops: 1,
            },
            Property {
                name: "componentBuffer",
                name_span: (561, 576),
                full: (561, 599),
                body: (462, 625),
                union_hops: 1,
            },
            Property {
                name: "key",
                name_span: (607, 610),
                full: (607, 618),
                body: (462, 625),
                union_hops: 1,
            },
        ],
    },
    Original {
        path: "types/options.d.ts",
        bytes: include_bytes!("../fixtures/typescript_union_type_properties/types/options.d.ts"),
        length: 9418,
        crlf_pairs: 349,
        name: "EsModule",
        alias: (1017, 1054),
        native_alias_end: None,
        alias_name: (1022, 1030),
        value: (1036, 1054),
        local: false,
        parameter: Some(Parameter {
            name: (1031, 1032),
            full: (1031, 1032),
            uses: &[(1036, 1037), (1051, 1052)],
        }),
        sites: &[Property {
            name: "default",
            name_span: (1042, 1049),
            full: (1042, 1052),
            body: (1040, 1054),
            union_hops: 1,
        }],
    },
    Original {
        path: "types/test/v3/reactivity-test.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_union_type_properties/types/test/v3/reactivity-test.ts"
        ),
        length: 9488,
        crlf_pairs: 397,
        name: "Steps",
        alias: (9195, 9237),
        native_alias_end: None,
        alias_name: (9200, 9205),
        value: (9208, 9237),
        local: true,
        parameter: None,
        sites: &[
            Property {
                name: "step",
                name_span: (9210, 9214),
                full: (9210, 9219),
                body: (9208, 9221),
                union_hops: 1,
            },
            Property {
                name: "step",
                name_span: (9226, 9230),
                full: (9226, 9235),
                body: (9224, 9237),
                union_hops: 1,
            },
        ],
    },
    Original {
        path: "types/test/v3/watch-test.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_union_type_properties/types/test/v3/watch-test.ts"
        ),
        length: 2360,
        crlf_pairs: 91,
        name: "Steps",
        alias: (2029, 2071),
        native_alias_end: None,
        alias_name: (2034, 2039),
        value: (2042, 2071),
        local: true,
        parameter: None,
        sites: &[
            Property {
                name: "step",
                name_span: (2044, 2048),
                full: (2044, 2053),
                body: (2042, 2055),
                union_hops: 1,
            },
            Property {
                name: "step",
                name_span: (2060, 2064),
                full: (2060, 2069),
                body: (2058, 2071),
                union_hops: 1,
            },
        ],
    },
    Original {
        path: "types/v3-define-async-component.d.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_union_type_properties/types/v3-define-async-component.d.ts"
        ),
        length: 685,
        crlf_pairs: 26,
        name: "AsyncComponentResolveResult",
        alias: (64, 132),
        native_alias_end: Some(146),
        alias_name: (69, 96),
        value: (114, 132),
        local: false,
        parameter: Some(Parameter {
            name: (97, 98),
            full: (97, 110),
            uses: &[(114, 115), (129, 130)],
        }),
        sites: &[Property {
            name: "default",
            name_span: (120, 127),
            full: (120, 130),
            body: (118, 132),
            union_hops: 1,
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

fn direct_tree(bytes: &[u8]) -> Tree {
    assert!(bytes.len() <= 16 * 1024);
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
            &mut |offset, _| &bytes[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .expect("bounded independent native parse of the whole original");
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, bytes.len()));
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
    assert_eq!(found.kind(), kind);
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
    let tree = direct_tree(info.bytes);
    let alias = node(
        &tree,
        (info.alias.0, info.native_alias_end.unwrap_or(info.alias.1)),
        "type_alias_declaration",
    );
    if let Some(native_end) = info.native_alias_end {
        let trailing = &info.bytes[info.alias.1..native_end];
        assert!(trailing.starts_with(b" //"));
    }
    let name = node(&tree, info.alias_name, "type_identifier");
    let value = node(&tree, info.value, "union_type");
    assert_eq!(alias.child_by_field_name("name"), Some(name));
    assert_eq!(alias.child_by_field_name("value"), Some(value));
    assert_eq!(value.parent(), Some(alias));
    assert_eq!(&info.bytes[name.byte_range()], info.name.as_bytes());
    let mut wrapper = alias.parent().unwrap();
    if info.local {
        assert_eq!(wrapper.kind(), "statement_block");
    } else {
        if wrapper.kind() == "export_statement" {
            wrapper = wrapper.parent().unwrap();
        }
        assert_eq!(wrapper, tree.root_node());
    }
    if let Some(parameter) = &info.parameter {
        let full = node(&tree, parameter.full, "type_parameter");
        let name = node(&tree, parameter.name, "type_identifier");
        assert_eq!(full.child_by_field_name("name"), Some(name));
        let parameters = full.parent().unwrap();
        assert_eq!(parameters.kind(), "type_parameters");
        assert_eq!(parameters.parent(), Some(alias));
        assert_eq!(
            alias.child_by_field_name("type_parameters"),
            Some(parameters)
        );
        assert_eq!(&info.bytes[name.byte_range()], b"T");
        for use_span in parameter.uses {
            let site = node(&tree, *use_span, "type_identifier");
            assert_eq!(&info.bytes[site.byte_range()], b"T");
            assert!(value.start_byte() <= site.start_byte() && site.end_byte() <= value.end_byte());
        }
    }
    for site in info.sites {
        let property = node(&tree, site.full, "property_signature");
        let name = node(&tree, site.name_span, "property_identifier");
        let body = node(&tree, site.body, "object_type");
        assert_eq!(property.child_by_field_name("name"), Some(name));
        assert_eq!(property.parent(), Some(body));
        assert_eq!(&info.bytes[name.byte_range()], site.name.as_bytes());
        assert_eq!(body.child(0).unwrap().kind(), "{");
        let last = u32::try_from(body.child_count().checked_sub(1).unwrap()).unwrap();
        assert_eq!(body.child(last).unwrap().kind(), "}");
        let mut current = body;
        for _ in 0..site.union_hops {
            current = current.parent().unwrap();
            assert_eq!(current.kind(), "union_type");
            assert!(!current.has_error() && !current.is_missing() && !current.is_error());
        }
        assert_eq!(current, value);
        assert_eq!(current.parent(), Some(alias));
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
    (site, entity)
}

fn contains(
    fixture: &Fixture,
    output: &AnalysisOutput,
    parent: SymbolId,
    child: SymbolId,
    full: (usize, usize),
) {
    let edges = output
        .document()
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(parent)
                && edge.object == RelationEndpoint::Entity(child)
                && edge
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span() == span(fixture, full))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        edges.len(),
        1,
        "one Contains for each exact written declaration"
    );
    source(edges[0].evidence.source.as_ref().unwrap(), fixture, full);
}

#[test]
fn original_union_aliases_retain_all_written_property_definitions() {
    let mut frames = Vec::new();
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
        let aliases = parsed
            .facts()
            .iter()
            .filter(|fact| {
                rootlight_adapter_sdk::structural_entity_kind(fact) == Some(EntityKind::TypeAlias)
                    && fact.span() == span(&fixture, info.alias)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            aliases.len(),
            1,
            "exact native TypeAlias declaration for {}",
            info.name
        );
        let label = if info.local {
            "typescript.local_type_alias.type_identifier.definition"
        } else {
            "typescript.type_identifier.definition"
        };
        let names = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str() == label
                    && fact.span() == span(&fixture, info.alias_name)
                    && fact.parent() == Some(aliases[0].local_id())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            names.len(),
            1,
            "existing exact native TypeAlias name Definition"
        );
        let (site, alias) = definition(
            &fixture,
            &output,
            info.name,
            EntityKind::TypeAlias,
            info.alias_name,
            info.alias,
        );
        assert_eq!(site.syntax_kind, label);
        source(
            alias.evidence.source.as_ref().unwrap(),
            &fixture,
            info.alias,
        );
        assert_eq!(alias.container, Some(ContainerRef::Entity(module)));
        assert_eq!(site.enclosing, Some(module));
        contains(&fixture, &output, module, alias.id, info.alias);
        let alias_id = alias.id;
        if let Some(parameter) = &info.parameter {
            let native = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.type_parameter.declaration"
                        && fact.span() == span(&fixture, parameter.full)
                })
                .collect::<Vec<_>>();
            assert_eq!(native.len(), 1);
            let names = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "typescript.type_identifier.definition"
                        && fact.span() == span(&fixture, parameter.name)
                        && fact.parent() == Some(native[0].local_id())
                })
                .collect::<Vec<_>>();
            assert_eq!(names.len(), 1);
            let (site, entity) = definition(
                &fixture,
                &output,
                "T",
                EntityKind::TypeParameter,
                parameter.name,
                parameter.full,
            );
            assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
            source(
                entity.evidence.source.as_ref().unwrap(),
                &fixture,
                parameter.full,
            );
            assert_eq!(entity.container, Some(ContainerRef::Entity(alias_id)));
            assert_eq!(site.enclosing, Some(alias_id));
            contains(&fixture, &output, alias_id, entity.id, parameter.full);
            for use_span in parameter.uses {
                let sites = output
                    .document()
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::TypeUse
                            && site.source.span() == span(&fixture, *use_span)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                let site = sites[0];
                source(&site.source, &fixture, *use_span);
                source(site.evidence.source.as_ref().unwrap(), &fixture, *use_span);
                assert_eq!(
                    site.syntax_kind,
                    "typescript.type_parameter.type_use.reference"
                );
                assert_eq!(site.syntactic_text_hash, content_hash(b"T"));
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Candidates {
                        symbols: vec![entity.id],
                        total_count: 1,
                        completeness: CoverageStatus::Complete,
                    }
                );
                assert_eq!(site.confidence.get(), 399);
            }
        }
        frames.push((fixture, parsed, output));
    }

    // Establish all five source/owner/generic prerequisites before probing the gap.
    assert_eq!(frames.len(), 5);
    let mut definition_ids = BTreeSet::new();
    let mut field_ids = BTreeSet::new();
    let mut branch_ids = BTreeSet::new();
    let mut written = 0;
    for (info, (fixture, parsed, output)) in ORIGINALS.iter().zip(&frames) {
        let mut branches = BTreeMap::new();
        for expected in info.sites {
            let owner = *branches.entry(expected.body).or_insert_with(|| {
                let body = span(fixture, expected.body);
                let shapes = output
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
                                .is_some_and(|source| source.span() == body)
                    })
                    .collect::<Vec<_>>();
                let [shape] = shapes.as_slice() else {
                    panic!("one written union branch at {body:?}");
                };
                assert_eq!(
                    shape.container,
                    Some(ContainerRef::File(fixture.snapshot.file()))
                );
                assert!(shape.flags.contains(&rootlight_ir::EntityFlag::Synthetic));
                assert!(branch_ids.insert(shape.id));
                shape.id
            });
            let (site, field) = definition(
                fixture,
                output,
                expected.name,
                EntityKind::Field,
                expected.name_span,
                expected.full,
            );
            assert_eq!(
                site.syntax_kind,
                "typescript.source_shape.property_identifier.definition"
            );
            assert_eq!(site.enclosing, Some(owner));
            assert_eq!(field.container, Some(ContainerRef::Entity(owner)));
            assert!(definition_ids.insert(site.id));
            assert!(field_ids.insert(field.id));
            source(
                field.evidence.source.as_ref().unwrap(),
                fixture,
                expected.full,
            );
            contains(fixture, output, owner, field.id, expected.full);
            let declarations = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str()
                            == "typescript.source_shape_field.declaration"
                        && fact.span() == span(fixture, expected.full)
                })
                .collect::<Vec<_>>();
            assert_eq!(declarations.len(), 1);
            let owners = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Signature
                        && fact.syntax_kind().as_str() == "typescript.source_type_shape.signature"
                        && fact.span() == span(fixture, expected.body)
                })
                .collect::<Vec<_>>();
            assert_eq!(owners.len(), 1);
            assert_eq!(declarations[0].parent(), Some(owners[0].local_id()));
            let names = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str()
                            == "typescript.source_shape.property_identifier.definition"
                        && fact.span() == span(fixture, expected.name_span)
                        && fact.parent() == Some(declarations[0].local_id())
                })
                .collect::<Vec<_>>();
            assert_eq!(names.len(), 1);
            written += 1;
        }
        let owners = branches.values().copied().collect::<BTreeSet<_>>();
        let definitions = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.enclosing.is_some_and(|owner| owners.contains(&owner))
                    && site.syntax_kind == "typescript.source_shape.property_identifier.definition"
            })
            .count();
        assert_eq!(definitions, info.sites.len());
        let edges = output.document().relations.iter().filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && matches!(edge.subject, RelationEndpoint::Entity(owner) if owners.contains(&owner))
                && matches!(edge.object, RelationEndpoint::Entity(symbol) if field_ids.contains(&symbol))
        }).count();
        assert_eq!(edges, info.sites.len(), "one Contains per written field");
    }
    assert_eq!(branch_ids.len(), 10);
    assert_eq!(field_ids.len(), 22);
    assert_eq!(written, 22);
    assert_eq!(definition_ids.len(), 22);
}
