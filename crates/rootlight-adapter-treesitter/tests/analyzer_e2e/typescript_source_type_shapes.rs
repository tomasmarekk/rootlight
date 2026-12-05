//! Native source-type literals retain their own written Struct and direct Fields.
//! Generic consumers and comparison patterns remain structurally opaque.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, SyntaxKindLabel, execute_parse,
    testkit::MockParseProvider,
};
use rootlight_ir::{ContainerRef, EntityFlag, EntityRecord, OccurrenceRecord};

const SOURCE: &str = "typescript.source_type_shape.signature";
const PATTERN: &str = "typescript.pattern_type_shape.signature";
const FIELD: &str = "typescript.source_shape.property_identifier.definition";
const QUOTED: &str = "typescript.source_shape.string.definition";
const INVENTORY: &[u8] = include_bytes!("../fixtures/typescript_source_type_shapes/SOURCE.json");
const OBLIGATIONS: &[u8] =
    include_bytes!("../fixtures/typescript_source_type_shapes/OBLIGATIONS.json");

/// Checks the type-owned representation without confusing runtime object members.
/// Callers keep zero for malformed, escaped, ambiguous or unsupported type cases.
pub(super) fn assert_opaque_members(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    name: &str,
    expected: usize,
) {
    let text = std::str::from_utf8(fixture.snapshot.content()).unwrap();
    let mut witnesses = Vec::new();
    for fact in parsed.facts().iter().filter(|fact| {
        fact.kind() == SyntaxFactKind::Occurrence
            && matches!(fact.syntax_kind().as_str(), FIELD | QUOTED)
    }) {
        let start = usize::try_from(fact.span().start_byte()).unwrap();
        let end = usize::try_from(fact.span().end_byte()).unwrap();
        let written = &text[start..end];
        let canonical = if fact.syntax_kind().as_str() == QUOTED {
            rootlight_adapter_sdk::decode_ecmascript_string_literal(written, &deadline()).unwrap()
        } else {
            Some(written.to_owned())
        };
        if canonical.as_deref() != Some(name) {
            continue;
        }
        let declaration = parsed
            .facts()
            .iter()
            .find(|parent| Some(parent.local_id()) == fact.parent())
            .unwrap();
        let metadata = parsed
            .facts()
            .iter()
            .find(|parent| Some(parent.local_id()) == declaration.parent())
            .unwrap();
        let full = (
            usize::try_from(declaration.span().start_byte()).unwrap(),
            usize::try_from(declaration.span().end_byte()).unwrap(),
        );
        let body = (
            usize::try_from(metadata.span().start_byte()).unwrap(),
            usize::try_from(metadata.span().end_byte()).unwrap(),
        );
        assert!(matches!(metadata.syntax_kind().as_str(), SOURCE | PATTERN));
        witnesses.push(Written {
            name: written,
            canonical: name,
            name_range: (start, end),
            full,
            body,
            body_text: &text[body.0..body.1],
            pattern: metadata.syntax_kind().as_str() == PATTERN,
        });
    }
    let object_ids =
        super::typescript_object_fields::assert_source_object_bundles(output.document());
    let named_fields = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Field && entity.canonical_name == name)
        .collect::<Vec<_>>();
    assert_eq!(
        named_fields
            .iter()
            .filter(|entity| !object_ids.contains(&entity.id))
            .count(),
        expected,
        "only the explicitly expected type-owned Fields may appear for {name}: {text}"
    );
    let mut object_names = Vec::new();
    for fact in parsed.facts().iter().filter(|fact| {
        fact.kind() == SyntaxFactKind::Occurrence
            && matches!(
                fact.syntax_kind().as_str(),
                "typescript.source_object_field.property_identifier.definition"
                    | "typescript.source_object_field.string.definition"
                    | "typescript.source_object_field.number.definition"
                    | "typescript.source_object_shorthand_field.definition"
                    | "typescript.source_object_computed_field.definition"
                    | "typescript.source_object_computed_literal_field.definition"
            )
    }) {
        let written = &text[usize::try_from(fact.span().start_byte()).unwrap()
            ..usize::try_from(fact.span().end_byte()).unwrap()];
        let canonical = if fact.syntax_kind().as_str()
            == "typescript.source_object_computed_literal_field.definition"
        {
            let literal = parsed.facts().iter().find(|candidate| {
                candidate.parent() == Some(fact.local_id())
                    && candidate.syntax_kind().as_str()
                        == "typescript.source_object_computed_literal.signature"
            });
            literal
                .and_then(|literal| {
                    let raw = &text[usize::try_from(literal.span().start_byte()).unwrap()
                        ..usize::try_from(literal.span().end_byte()).unwrap()];
                    rootlight_adapter_sdk::decode_ecmascript_string_literal(raw, &deadline())
                        .unwrap()
                })
                .filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
                .or_else(|| Some("<computed-property>".to_owned()))
        } else if fact.syntax_kind().as_str()
            == "typescript.source_object_computed_field.definition"
        {
            Some("<computed-property>".to_owned())
        } else if fact.syntax_kind().as_str() == "typescript.source_object_field.string.definition"
        {
            rootlight_adapter_sdk::decode_ecmascript_string_literal(written, &deadline()).unwrap()
        } else {
            Some(written.to_owned())
        };
        if canonical
            .as_deref()
            .is_some_and(|key| key == name && !key.is_empty() && !key.chars().any(char::is_control))
        {
            object_names.push(fact.span());
        }
    }
    let object_fields = named_fields
        .iter()
        .filter(|entity| object_ids.contains(&entity.id))
        .collect::<Vec<_>>();
    assert_eq!(
        object_fields.len(),
        object_names.len(),
        "written runtime object Fields are counted separately for {name}: {text}"
    );
    for field in object_fields {
        let definitions = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: field.id })
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert!(object_names.contains(&definitions[0].source.span()));
    }
    assert_eq!(
        witnesses.len(),
        expected,
        "explicit source-shape witnesses for {name}: {text}"
    );
    for witness in &witnesses {
        assert_written(fixture, parsed, output, witness);
    }
}

struct Original {
    path: &'static str,
    raw: &'static [u8],
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "packages/compiler-sfc/src/compileScript.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/packages/compiler-sfc/src/compileScript.ts.fixture"
        ),
    },
    Original {
        path: "src/compiler/parser/text-parser.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/src/compiler/parser/text-parser.ts"
        ),
    },
    Original {
        path: "src/core/vdom/helpers/update-listeners.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/src/core/vdom/helpers/update-listeners.ts"
        ),
    },
    Original {
        path: "src/platforms/web/runtime/components/transition-group.ts",
        raw: include_bytes!(
            "../fixtures/typescript_parameter_intersection_properties/src/platforms/web/runtime/components/transition-group.ts"
        ),
    },
    Original {
        path: "src/shared/util.ts",
        raw: include_bytes!("../fixtures/typescript_calls/vue-util.ts"),
    },
    Original {
        path: "src/types/options.ts",
        raw: include_bytes!("../fixtures/vue_typescript_parser/options.ts"),
    },
    Original {
        path: "src/types/vnode.ts",
        raw: include_bytes!(
            "../fixtures/typescript_nested_interface_properties/src/types/vnode.ts"
        ),
    },
    Original {
        path: "test/test-env.d.ts",
        raw: include_bytes!("../fixtures/typescript_variable_type_properties/test/test-env.d.ts"),
    },
    Original {
        path: "test/transition/transition.spec.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/test/transition/transition.spec.ts"
        ),
    },
    Original {
        path: "test/unit/features/v3/apiLifecycle.spec.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/test/unit/features/v3/apiLifecycle.spec.ts"
        ),
    },
    Original {
        path: "test/unit/features/v3/apiWatch.spec.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/test/unit/features/v3/apiWatch.spec.ts"
        ),
    },
    Original {
        path: "test/unit/features/v3/reactivity/computed.spec.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/test/unit/features/v3/reactivity/computed.spec.ts"
        ),
    },
    Original {
        path: "test/unit/features/v3/reactivity/reactive.spec.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/test/unit/features/v3/reactivity/reactive.spec.ts"
        ),
    },
    Original {
        path: "test/unit/features/v3/reactivity/ref.spec.ts",
        raw: include_bytes!(
            "../fixtures/typescript_variable_type_properties/test/unit/features/v3/reactivity/ref.spec.ts"
        ),
    },
    Original {
        path: "test/unit/features/v3/reactivity/shallowReactive.spec.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/test/unit/features/v3/reactivity/shallowReactive.spec.ts"
        ),
    },
    Original {
        path: "types/options.d.ts",
        raw: include_bytes!("../fixtures/typescript_union_type_properties/types/options.d.ts"),
    },
    Original {
        path: "types/test/async-component-test.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/types/test/async-component-test.ts"
        ),
    },
    Original {
        path: "types/test/setup-helpers-test.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/types/test/setup-helpers-test.ts"
        ),
    },
    Original {
        path: "types/test/v3/define-component-test.tsx",
        raw: include_bytes!("../fixtures/typescript_signature_proof/define-component-test.tsx"),
    },
    Original {
        path: "types/test/v3/reactivity-test.ts",
        raw: include_bytes!(
            "../fixtures/typescript_union_type_properties/types/test/v3/reactivity-test.ts"
        ),
    },
    Original {
        path: "types/test/v3/setup-test.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/types/test/v3/setup-test.ts"
        ),
    },
    Original {
        path: "types/test/v3/watch-test.ts",
        raw: include_bytes!(
            "../fixtures/typescript_union_type_properties/types/test/v3/watch-test.ts"
        ),
    },
    Original {
        path: "types/v3-component-options.d.ts",
        raw: include_bytes!(
            "../fixtures/typescript_generic_type_parameter_uses/v3-component-options.d.ts"
        ),
    },
    Original {
        path: "types/v3-component-props.d.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/types/v3-component-props.d.ts"
        ),
    },
    Original {
        path: "types/v3-component-public-instance.d.ts",
        raw: include_bytes!(
            "../fixtures/typescript_source_type_shapes/types/v3-component-public-instance.d.ts"
        ),
    },
    Original {
        path: "types/v3-define-component.d.ts",
        raw: include_bytes!(
            "../fixtures/typescript_generic_type_parameter_uses/v3-define-component.d.ts"
        ),
    },
    Original {
        path: "types/vue.d.ts",
        raw: include_bytes!("../fixtures/typescript_source_type_shapes/types/vue.d.ts"),
    },
];

type ByteRange = (usize, usize);
struct Written<'a> {
    name: &'a str,
    canonical: &'a str,
    name_range: ByteRange,
    full: ByteRange,
    body: ByteRange,
    body_text: &'a str,
    pattern: bool,
}

fn case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn input<'a>(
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

fn frame(fixture: &Fixture, selected: LanguageCase) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let request = input(fixture, selected, EncodingId::utf8(), &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, selected),
        &request,
        &ExtensionSupport::default(),
    );
    assert_eq!(
        parsed.report().coverage().status(),
        CoverageStatus::Complete
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(
        output.document().files[0].content_hash,
        content_hash(fixture.snapshot.content())
    );
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    (parsed, output)
}

fn span(fixture: &Fixture, range: ByteRange) -> SourceSpan {
    SourceSpan::new(
        fixture.source.span().file(),
        u64::try_from(range.0).unwrap(),
        u64::try_from(range.1).unwrap(),
    )
    .unwrap()
}

fn source(fixture: &Fixture, range: ByteRange) -> SourceRef {
    SourceRef::new(
        fixture.source.repository(),
        fixture.source.generation(),
        span(fixture, range),
        fixture.source.content_hash(),
        None,
    )
}

fn raw<'a>(
    fixture: &Fixture,
    parsed: &'a ParseOutput,
    kind: SyntaxFactKind,
    label: &str,
    range: ByteRange,
) -> &'a SyntaxFact {
    let facts = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == kind
                && fact.syntax_kind().as_str() == label
                && fact.span() == span(fixture, range)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        facts.len(),
        1,
        "{}: one exact raw {label} at {range:?}; same-span labels: {:?}",
        fixture.relative.as_str(),
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.span() == span(fixture, range))
            .map(|fact| (fact.kind(), fact.syntax_kind().as_str()))
            .collect::<Vec<_>>()
    );
    facts[0]
}

fn definition<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    name: ByteRange,
    full: ByteRange,
    kind: EntityKind,
    label: &str,
) -> (&'a OccurrenceRecord, &'a EntityRecord) {
    let definitions = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition && site.source == source(fixture, name)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        definitions.len(),
        1,
        "one exact own {kind:?} Definition at {name:?}"
    );
    let site = definitions[0];
    assert_eq!(site.syntax_kind, label);
    assert_eq!(site.evidence.source.as_ref(), Some(&source(fixture, full)));
    assert_eq!(
        site.id,
        rootlight_ir::derive_occurrence_record_id(site).unwrap()
    );
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("the written own Definition resolves")
    };
    let entity = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.language, "typescript");
    assert_eq!(
        entity.evidence.source.as_ref(),
        Some(&source(fixture, full))
    );
    assert_eq!(site.provenance, entity.provenance);
    let provenance = output
        .document()
        .provenance
        .iter()
        .find(|record| record.id == entity.provenance)
        .unwrap();
    assert_eq!(
        provenance.input_sources,
        std::slice::from_ref(&fixture.source)
    );
    let claims = output
        .document()
        .extensions
        .iter()
        .filter_map(|envelope| rootlight_ir::decode_symbol_identity_claim_envelope(envelope).ok())
        .filter(|claim| claim.symbol == symbol)
        .collect::<Vec<_>>();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].container, entity.container);
    assert_eq!(claims[0].derived_symbol(), symbol);
    (site, entity)
}

fn contains(output: &AnalysisOutput, parent: RelationEndpoint, child: &EntityRecord) {
    let edges = output
        .document()
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.object == RelationEndpoint::Entity(child.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].subject, parent);
    assert_eq!(edges[0].evidence.source, child.evidence.source);
    assert_eq!(
        edges[0].id,
        rootlight_ir::derive_relation_record_id(edges[0]).unwrap()
    );
}

fn assert_written(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    written: &Written<'_>,
) -> (SymbolId, SymbolId) {
    let metadata = raw(
        fixture,
        parsed,
        SyntaxFactKind::Signature,
        if written.pattern { PATTERN } else { SOURCE },
        written.body,
    );
    let declaration = raw(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.source_shape_field.declaration",
        written.full,
    );
    let label = if written.name.starts_with('\'') || written.name.starts_with('"') {
        QUOTED
    } else {
        FIELD
    };
    let own = raw(
        fixture,
        parsed,
        SyntaxFactKind::Occurrence,
        label,
        written.name_range,
    );
    assert_eq!(
        declaration.parent(),
        Some(metadata.local_id()),
        "direct membership requires the exact immediate body witness"
    );
    assert_eq!(own.parent(), Some(declaration.local_id()));
    let root_label = if written.pattern {
        "typescript.pattern_type_shape.definition"
    } else {
        "typescript.source_type_shape.definition"
    };
    let (root_definition, root) = definition(
        fixture,
        output,
        written.body,
        written.body,
        EntityKind::Struct,
        root_label,
    );
    assert_eq!(root.flags, [EntityFlag::Synthetic]);
    assert_eq!(
        root.canonical_name,
        if written.pattern {
            "<type-pattern>"
        } else {
            "<type-literal>"
        }
    );
    assert_eq!(root.display_name, root.canonical_name);
    assert_eq!(
        root.container,
        Some(ContainerRef::File(fixture.source.span().file()))
    );
    assert_eq!(root_definition.enclosing, None);
    assert_eq!(
        root_definition.syntactic_text_hash,
        content_hash(written.body_text.as_bytes())
    );
    contains(
        output,
        RelationEndpoint::File(fixture.source.span().file()),
        root,
    );
    let (field_definition, field) = definition(
        fixture,
        output,
        written.name_range,
        written.full,
        EntityKind::Field,
        label,
    );
    assert!(!field.flags.contains(&EntityFlag::Synthetic));
    assert_eq!(field.canonical_name, written.canonical);
    assert_eq!(field.container, Some(ContainerRef::Entity(root.id)));
    assert_eq!(field_definition.enclosing, Some(root.id));
    assert_eq!(
        field_definition.syntactic_text_hash,
        content_hash(written.name.as_bytes())
    );
    contains(output, RelationEndpoint::Entity(root.id), field);
    assert!(
        !output.document().occurrences.iter().any(|site| {
            site.role != OccurrenceRole::Definition
                && match &site.target {
                    OccurrenceTarget::Resolved { symbol } => {
                        *symbol == root.id || *symbol == field.id
                    }
                    OccurrenceTarget::Candidates { symbols, .. } => {
                        symbols.contains(&root.id) || symbols.contains(&field.id)
                    }
                    OccurrenceTarget::Unresolved { .. } => false,
                }
        }),
        "source-only shapes do not enter bare binding or candidate sets"
    );
    (root.id, field.id)
}

fn range(value: &serde_json::Value) -> ByteRange {
    (
        usize::try_from(value[0].as_u64().unwrap()).unwrap(),
        usize::try_from(value[1].as_u64().unwrap()).unwrap(),
    )
}

#[test]
fn whole_original_source_type_shapes_keep_all_written_members() {
    let inventory: serde_json::Value = serde_json::from_slice(INVENTORY).unwrap();
    let obligations: serde_json::Value = serde_json::from_slice(OBLIGATIONS).unwrap();
    let rows = obligations["rows"].as_array().unwrap();
    assert_eq!(ORIGINALS.len(), 27);
    assert_eq!(inventory["files"].as_array().unwrap().len(), 27);
    assert_eq!(rows.len(), 99);
    assert_eq!(rows.iter().filter(|row| row["pattern"] == true).count(), 13);
    let mut sites = BTreeSet::new();
    let mut bodies = BTreeSet::new();
    for original in ORIGINALS {
        let record = inventory["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["original_path"] == original.path)
            .unwrap();
        assert_eq!(
            record["bytes"].as_u64().unwrap(),
            u64::try_from(original.raw.len()).unwrap()
        );
        let fixture = Fixture::new(case(original.path), original.raw);
        let (parsed, output) = frame(&fixture, case(original.path));
        for row in rows.iter().filter(|row| row["path"] == original.path) {
            let name_range = range(&row["NAME"]);
            let full = range(&row["FULL"]);
            let body = range(&row["object_type"]);
            let name = row["name"].as_str().unwrap();
            assert_eq!(&original.raw[name_range.0..name_range.1], name.as_bytes());
            let canonical = if row["name_kind"] == "string" {
                assert_eq!(name, "'@binding'");
                "@binding"
            } else {
                name
            };
            let written = Written {
                name,
                canonical,
                name_range,
                full,
                body,
                body_text: std::str::from_utf8(&original.raw[body.0..body.1]).unwrap(),
                pattern: row["pattern"].as_bool().unwrap(),
            };
            let _ = assert_written(&fixture, &parsed, &output, &written);
            assert!(sites.insert((original.path, name_range)));
            bodies.insert((original.path, body));
        }
    }
    assert_eq!(sites.len(), 99);
    assert_eq!(bodies.len(), 68);
}

fn written<'a>(text: &'a str, name: &'a str, full: &str, body: &str, pattern: bool) -> Written<'a> {
    let body_start = text.find(body).unwrap();
    let full_start = body_start + body.find(full).unwrap();
    let name_start = full_start + full.find(name).unwrap();
    Written {
        name,
        canonical: name,
        name_range: (name_start, name_start + name.len()),
        full: (full_start, full_start + full.len()),
        body: (body_start, body_start + body.len()),
        body_text: &text[body_start..body_start + body.len()],
        pattern,
    }
}

#[test]
fn source_type_shapes_keep_patterns_and_generic_consumers_opaque() {
    let text = concat!(
        "type Box<T> = Wrapper<{ opaque: T }>;\n",
        "type Pattern<T> = T extends { tag: T; nested: { leaf: T } } ? number : never;\n",
        "const result = consume<{ input: number }>();\n",
        "const arrow = (): { returned: number } => ({ returned: 1 });\n",
        "type Map = { [key: string]: number | { descriptor: string } };\n",
        "interface Named { legacy: number }\n",
        "opaque; tag; nested; leaf; input; returned; descriptor;\n",
    );
    for path in ["src/shapes.ts", "src/shapes.tsx"] {
        let fixture = Fixture::new(case(path), text.as_bytes());
        let (parsed, output) = frame(&fixture, case(path));
        for expected in [
            written(text, "opaque", "opaque: T", "{ opaque: T }", false),
            written(
                text,
                "tag",
                "tag: T",
                "{ tag: T; nested: { leaf: T } }",
                true,
            ),
            written(
                text,
                "nested",
                "nested: { leaf: T }",
                "{ tag: T; nested: { leaf: T } }",
                true,
            ),
            written(text, "leaf", "leaf: T", "{ leaf: T }", true),
            written(text, "input", "input: number", "{ input: number }", false),
            written(
                text,
                "returned",
                "returned: number",
                "{ returned: number }",
                false,
            ),
            written(
                text,
                "descriptor",
                "descriptor: string",
                "{ descriptor: string }",
                false,
            ),
        ] {
            let _ = assert_written(&fixture, &parsed, &output, &expected);
            let last = text.rfind(&format!("{};", expected.name)).unwrap();
            let sites = output
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span() == span(&fixture, (last, last + expected.name.len()))
                })
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            assert!(matches!(
                sites[0].target,
                OccurrenceTarget::Unresolved { .. }
            ));
        }
        for (declaration, usage) in [("Box<T>", "opaque: T"), ("Pattern<T>", "leaf: T")] {
            let name = text.find(declaration).unwrap() + declaration.find('T').unwrap();
            let own = output
                .document()
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source.span() == span(&fixture, (name, name + 1))
                })
                .unwrap();
            let OccurrenceTarget::Resolved { symbol: binder } = own.target else {
                panic!("the generic declaration owns its exact NAME Definition")
            };
            let binder_entity = output
                .document()
                .entities
                .iter()
                .find(|entity| entity.id == binder)
                .unwrap();
            assert_eq!(binder_entity.kind, EntityKind::TypeParameter);
            assert_eq!(binder_entity.canonical_name, "T");
            let owner = output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::TypeAlias
                        && entity.canonical_name == declaration.split('<').next().unwrap()
                })
                .unwrap();
            assert_eq!(
                binder_entity.container,
                Some(ContainerRef::Entity(owner.id))
            );
            let use_start = text.find(usage).unwrap() + usage.len() - 1;
            let uses = output
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::TypeUse
                        && site.source.span() == span(&fixture, (use_start, use_start + 1))
                })
                .collect::<Vec<_>>();
            assert_eq!(uses.len(), 1);
            let type_use = raw(
                &fixture,
                &parsed,
                SyntaxFactKind::Occurrence,
                "typescript.type_identifier.reference",
                (use_start, use_start + 1),
            );
            let parent = parsed
                .facts()
                .iter()
                .find(|fact| Some(fact.local_id()) == type_use.parent())
                .unwrap();
            assert!(
                !matches!(
                    parent.syntax_kind().as_str(),
                    SOURCE | PATTERN | "typescript.source_shape_field.declaration"
                ),
                "new metadata and Fields do not reparent independent TypeUses"
            );
            assert_eq!(
                uses[0].target,
                OccurrenceTarget::Candidates {
                    symbols: vec![binder],
                    total_count: 1,
                    completeness: CoverageStatus::Complete,
                },
                "the independent TypeUse retains only its actual source-owned generic binder"
            );
            assert_eq!(uses[0].confidence.get(), 399);
        }
        assert_eq!(
            output
                .document()
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Function)
                .count(),
            0,
            "a typed runtime arrow does not acquire a fabricated named Function"
        );
        let named = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Interface && entity.canonical_name == "Named")
            .unwrap();
        let legacy = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "legacy")
            .unwrap();
        assert_eq!(legacy.container, Some(ContainerRef::Entity(named.id)));
    }
}

#[test]
fn source_type_shapes_own_direct_methods_without_reparenting_lexical_facts() {
    const METHOD_OWNER: &str = "typescript.source_shape_method_owner.signature";
    const METHOD: &str = "typescript.method_signature.declaration";
    const NAME: &str = "typescript.property_identifier.definition";
    let text = concat!(
        "interface Carrier {\n",
        "  create: (seed: Value) => { calls: { count(): number }; sibling: Value };\n",
        "  compile(template: string): { render(element: Value): Value; output: Value };\n",
        "  direct(parameter: Value): Value;\n",
        "}\n",
        "type Independent = { legacy(independent: Value): Value };\n",
        "type Value = string;\n",
    );
    let range = |written: &str| {
        let start = text.find(written).unwrap();
        (start, start + written.len())
    };
    let name_range = |written: &str, token: &str| {
        let start = range(written).0;
        assert!(written.starts_with(token));
        (start, start + token.len())
    };
    for path in ["src/method-owners.ts", "src/method-owners.tsx"] {
        let fixture = Fixture::new(case(path), text.as_bytes());
        let (parsed, output) = frame(&fixture, case(path));
        let carrier = output
            .document()
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Interface && entity.canonical_name == "Carrier"
            })
            .unwrap();
        let alias = output
            .document()
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::TypeAlias && entity.canonical_name == "Independent"
            })
            .unwrap();
        for (method_name, method_text, body_text) in [
            ("count", "count(): number", "{ count(): number }"),
            (
                "render",
                "render(element: Value): Value",
                "{ render(element: Value): Value; output: Value }",
            ),
        ] {
            let method_range = range(method_text);
            let body_range = range(body_text);
            let metadata = raw(
                &fixture,
                &parsed,
                SyntaxFactKind::Signature,
                SOURCE,
                body_range,
            );
            let certificate = raw(
                &fixture,
                &parsed,
                SyntaxFactKind::Signature,
                METHOD_OWNER,
                method_range,
            );
            assert_eq!(certificate.parent(), Some(metadata.local_id()));
            let declaration = raw(
                &fixture,
                &parsed,
                SyntaxFactKind::Declaration,
                METHOD,
                method_range,
            );
            assert_ne!(declaration.parent(), Some(certificate.local_id()));
            assert_ne!(declaration.parent(), Some(metadata.local_id()));
            let (_, owner) = definition(
                &fixture,
                &output,
                body_range,
                body_range,
                EntityKind::Struct,
                "typescript.source_type_shape.definition",
            );
            assert_eq!(owner.canonical_name, "<type-literal>");
            assert_eq!(owner.flags, [EntityFlag::Synthetic]);
            assert_eq!(
                owner.container,
                Some(ContainerRef::File(fixture.source.span().file()))
            );
            let (_, method) = definition(
                &fixture,
                &output,
                name_range(method_text, method_name),
                method_range,
                EntityKind::Method,
                NAME,
            );
            assert_eq!(method.container, Some(ContainerRef::Entity(owner.id)));
            contains(&output, RelationEndpoint::Entity(owner.id), method);
            if method_name == "render" {
                let parameter_name = name_range("element: Value", "element");
                let parameter = raw(
                    &fixture,
                    &parsed,
                    SyntaxFactKind::Declaration,
                    "typescript.parameter.declaration",
                    parameter_name,
                );
                assert_eq!(parameter.parent(), Some(declaration.local_id()));
                let (_, parameter) = definition(
                    &fixture,
                    &output,
                    parameter_name,
                    parameter_name,
                    EntityKind::Parameter,
                    "typescript.identifier.definition",
                );
                assert_eq!(parameter.container, Some(ContainerRef::Entity(method.id)));
                contains(&output, RelationEndpoint::Entity(method.id), parameter);
            }
        }
        assert_written(
            &fixture,
            &parsed,
            &output,
            &written(
                text,
                "output",
                "output: Value",
                "{ render(element: Value): Value; output: Value }",
                false,
            ),
        );
        for (name, method_text, parent) in [
            ("direct", "direct(parameter: Value): Value", carrier),
            ("legacy", "legacy(independent: Value): Value", alias),
        ] {
            let method_range = range(method_text);
            let (_, method) = definition(
                &fixture,
                &output,
                name_range(method_text, name),
                method_range,
                EntityKind::Method,
                NAME,
            );
            assert_eq!(method.container, Some(ContainerRef::Entity(parent.id)));
            contains(&output, RelationEndpoint::Entity(parent.id), method);
            let opening = method_range.0 + name.len();
            let label = match parent.kind {
                EntityKind::Interface => "typescript.named_interface_method.signature",
                EntityKind::TypeAlias => "typescript.named_alias_method.signature",
                _ => unreachable!(),
            };
            assert_eq!(
                parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.syntax_kind().as_str() == label
                            && fact.span() == span(&fixture, (opening, opening + 1))
                    })
                    .count(),
                1
            );
            assert!(!parsed.facts().iter().any(|fact| {
                fact.syntax_kind().as_str() == METHOD_OWNER
                    && fact.span() == span(&fixture, method_range)
            }));
        }
        let fragment = "sibling: Value";
        let value = range(fragment).1 - "Value".len();
        let value_range = (value, value + "Value".len());
        let type_use = raw(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            "typescript.type_identifier.reference",
            value_range,
        );
        let parent = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == type_use.parent())
            .unwrap();
        assert!(!matches!(
            parent.syntax_kind().as_str(),
            METHOD_OWNER | SOURCE | PATTERN
        ));
        assert_eq!(
            output
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::TypeUse
                        && site.source == source(&fixture, value_range)
                })
                .count(),
            1
        );
    }
}

#[test]
fn directly_annotated_literals_own_methods_and_keep_legacy_fields() {
    const METHOD_OWNER: &str = "typescript.source_shape_method_owner.signature";
    let text = concat!(
        "type Value = string;\n",
        "declare const registry: { capacity: Value; create: () => { calls: { count(): number } }; addMatchers(value: Value): void };\n",
        "interface Carrier { util: { enabled: boolean; warn(message: Value): void }; }\n",
        "type Named = { label: Value; legacy(input: Value): void };\n",
        "declare const list: { arrayOnly(input: Value): void }[];\n",
    );
    let ranges = |written: &str, name: &str| {
        let start = text.find(written).unwrap();
        let at = start + written.find(name).unwrap();
        ((at, at + name.len()), (start, start + written.len()))
    };
    let fixture = Fixture::new(case("src/direct-method-owners.d.ts"), text.as_bytes());
    let (parsed, output) = frame(&fixture, case("src/direct-method-owners.d.ts"));
    let named = |kind, name| {
        let rows = output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == kind && entity.canonical_name == name)
            .collect::<Vec<_>>();
        let [entity] = rows.as_slice() else {
            panic!("one {kind:?} {name}: {rows:?}");
        };
        *entity
    };
    let registry = named(EntityKind::Variable, "registry");
    let carrier = named(EntityKind::Interface, "Carrier");
    let alias = named(EntityKind::TypeAlias, "Named");
    let util = named(EntityKind::Field, "util");
    assert_eq!(util.container, Some(ContainerRef::Entity(carrier.id)));
    contains(&output, RelationEndpoint::Entity(carrier.id), util);
    for (name, declaration, syntax, owner) in [
        (
            "capacity",
            "capacity: Value",
            "typescript.variable_field.property_identifier.definition",
            registry,
        ),
        (
            "enabled",
            "enabled: boolean",
            "typescript.interface_field.property_identifier.definition",
            util,
        ),
        (
            "label",
            "label: Value",
            "typescript.type_alias.property_identifier.definition",
            alias,
        ),
    ] {
        let (token, full) = ranges(declaration, name);
        let (_, field) = definition(&fixture, &output, token, full, EntityKind::Field, syntax);
        assert_eq!(field.container, Some(ContainerRef::Entity(owner.id)));
        contains(&output, RelationEndpoint::Entity(owner.id), field);
    }
    for (name, written, body, former_owner) in [
        (
            "addMatchers",
            "addMatchers(value: Value): void",
            "{ capacity: Value; create: () => { calls: { count(): number } }; addMatchers(value: Value): void }",
            registry,
        ),
        (
            "warn",
            "warn(message: Value): void",
            "{ enabled: boolean; warn(message: Value): void }",
            util,
        ),
    ] {
        let (token, full) = ranges(written, name);
        let (_, literal) = ranges(body, body);
        let shape = raw(
            &fixture,
            &parsed,
            SyntaxFactKind::Signature,
            SOURCE,
            literal,
        );
        let certificate = raw(
            &fixture,
            &parsed,
            SyntaxFactKind::Signature,
            METHOD_OWNER,
            full,
        );
        assert_eq!(certificate.parent(), Some(shape.local_id()));
        let (_, owner) = definition(
            &fixture,
            &output,
            literal,
            literal,
            EntityKind::Struct,
            "typescript.source_type_shape.definition",
        );
        assert_eq!(owner.canonical_name, "<type-literal>");
        let (site, method) = definition(
            &fixture,
            &output,
            token,
            full,
            EntityKind::Method,
            "typescript.property_identifier.definition",
        );
        assert_eq!(method.container, Some(ContainerRef::Entity(owner.id)));
        assert_eq!(site.enclosing, Some(owner.id));
        contains(&output, RelationEndpoint::Entity(owner.id), method);
        assert!(!output.document().relations.iter().any(|relation| {
            relation.predicate == RelationPredicate::Contains
                && relation.subject == RelationEndpoint::Entity(former_owner.id)
                && relation.object == RelationEndpoint::Entity(method.id)
        }));
    }
    let (_, literal) = ranges("{ count(): number }", "{ count(): number }");
    let (_, nested) = definition(
        &fixture,
        &output,
        literal,
        literal,
        EntityKind::Struct,
        "typescript.source_type_shape.definition",
    );
    let (token, full) = ranges("count(): number", "count");
    let (_, count) = definition(
        &fixture,
        &output,
        token,
        full,
        EntityKind::Method,
        "typescript.property_identifier.definition",
    );
    assert_eq!(count.container, Some(ContainerRef::Entity(nested.id)));
    contains(&output, RelationEndpoint::Entity(nested.id), count);

    for written in [
        "legacy(input: Value): void",
        "arrayOnly(input: Value): void",
    ] {
        let (_, full) = ranges(written, written);
        assert!(!parsed.facts().iter().any(|fact| {
            fact.syntax_kind().as_str() == METHOD_OWNER && fact.span() == span(&fixture, full)
        }));
    }
    let (token, full) = ranges("legacy(input: Value): void", "legacy");
    let (_, method) = definition(
        &fixture,
        &output,
        token,
        full,
        EntityKind::Method,
        "typescript.property_identifier.definition",
    );
    assert_eq!(method.container, Some(ContainerRef::Entity(alias.id)));
    contains(&output, RelationEndpoint::Entity(alias.id), method);
}

#[test]
fn source_type_shapes_refuse_ambiguous_names_and_unproved_immediate_owners() {
    let text = concat!(
        "type Named = { reserved: number };\n",
        "type Duplicate = Wrap<{ repeat: number; repeat: string }>;\n",
        "type Escaped = Wrap<{ \\u0072epeat: number; repeat: string }>;\n",
        "type Quoted = Wrap<{ 'same': number; same: string }>;\n",
        "const value = consume<{ wrapper: { healthy: number } }>();\n",
    );
    let selected = case("src/refused-shapes.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = frame(&fixture, selected);
    let expected = written(
        text,
        "healthy",
        "healthy: number",
        "{ healthy: number }",
        false,
    );
    let _ = assert_written(&fixture, &parsed, &output, &expected);
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field
                && matches!(entity.canonical_name.as_str(), "repeat" | "same"))
    );
    let metadata = raw(
        &fixture,
        &parsed,
        SyntaxFactKind::Signature,
        SOURCE,
        expected.body,
    );
    let named_start = text.find("Named").unwrap();
    let named = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.type_identifier.definition"
                && fact.span() == span(&fixture, (named_start, named_start + 5))
        })
        .unwrap();
    for fault in [
        "unrecognized-metadata",
        "outer-metadata-donation",
        "duplicate-metadata",
        "wrong-metadata-kind",
        "missing-named-owner",
    ] {
        let mut facts = parsed.facts().to_vec();
        match fault {
            "unrecognized-metadata" => {
                let replacement = SyntaxFact::new(
                    metadata.local_id(),
                    metadata.parent(),
                    metadata.kind(),
                    metadata.span(),
                    metadata.depth(),
                    SyntaxKindLabel::new("typescript.unavailable.signature").unwrap(),
                );
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == metadata.local_id())
                    .unwrap() = replacement;
            }
            "outer-metadata-donation" => {
                let outer = written(
                    text,
                    "wrapper",
                    "wrapper: { healthy: number }",
                    "{ wrapper: { healthy: number } }",
                    false,
                );
                let outer_metadata = raw(
                    &fixture,
                    &parsed,
                    SyntaxFactKind::Signature,
                    SOURCE,
                    outer.body,
                );
                let declaration = raw(
                    &fixture,
                    &parsed,
                    SyntaxFactKind::Declaration,
                    "typescript.source_shape_field.declaration",
                    expected.full,
                );
                let replacement = SyntaxFact::new(
                    declaration.local_id(),
                    Some(outer_metadata.local_id()),
                    declaration.kind(),
                    declaration.span(),
                    declaration.depth(),
                    declaration.syntax_kind().clone(),
                );
                facts.retain(|fact| fact.local_id() != metadata.local_id());
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == declaration.local_id())
                    .unwrap() = replacement;
            }
            "duplicate-metadata" => {
                let next = facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1;
                facts.push(SyntaxFact::new(
                    next,
                    metadata.parent(),
                    metadata.kind(),
                    metadata.span(),
                    metadata.depth(),
                    metadata.syntax_kind().clone(),
                ));
            }
            "wrong-metadata-kind" => {
                let replacement = SyntaxFact::new(
                    metadata.local_id(),
                    metadata.parent(),
                    SyntaxFactKind::Comment,
                    metadata.span(),
                    metadata.depth(),
                    metadata.syntax_kind().clone(),
                );
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == metadata.local_id())
                    .unwrap() = replacement;
            }
            "missing-named-owner" => facts.retain(|fact| fact.local_id() != named.local_id()),
            _ => unreachable!(),
        }
        let native =
            TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap())
                .unwrap();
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
        let analyzer = TreeSitterAnalyzer::new(
            Arc::new(mock),
            producer_identity(),
            language(selected),
            selected.frontend,
            content_hash(BINARY_SEED),
        )
        .unwrap();
        let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
        let refused = analyze(
            &analyzer,
            &input(&fixture, selected, EncodingId::utf8(), &budget),
            &ExtensionSupport::default(),
        );
        validate_ir_document(
            refused.document(),
            budget.ir(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        if fault == "missing-named-owner" {
            assert!(
                !refused
                    .document()
                    .entities
                    .iter()
                    .any(|entity| entity.kind == EntityKind::Field
                        && entity.canonical_name == "reserved")
            );
            let _ = assert_written(&fixture, &parsed, &refused, &expected);
        } else {
            assert!(!refused.document().entities.iter().any(|entity| entity.kind
                == EntityKind::Field
                && entity.canonical_name == "healthy"));
            assert_eq!(
                refused
                    .document()
                    .entities
                    .iter()
                    .filter(|entity| entity.kind == EntityKind::Field
                        && entity.canonical_name == "reserved")
                    .count(),
                1
            );
        }
        let reserved = written(
            text,
            "reserved",
            "reserved: number",
            "{ reserved: number }",
            false,
        );
        assert!(
            !refused
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Struct
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span() == span(&fixture, reserved.body))),
            "a failed genuine named owner never retries as an anonymous shape"
        );
    }
}

struct EncodingCase {
    label: &'static str,
    little: Option<bool>,
    bom: bool,
}
fn encoded(text: &str, encoding: &EncodingCase) -> Vec<u8> {
    if let Some(little) = encoding.little {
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
        let mut raw = if encoding.bom {
            vec![0xef, 0xbb, 0xbf]
        } else {
            Vec::new()
        };
        raw.extend_from_slice(text.as_bytes());
        raw
    }
}
fn physical(text: &str, value: ByteRange, encoding: &EncodingCase) -> ByteRange {
    if encoding.little.is_some() {
        (
            2 + text[..value.0].encode_utf16().count() * 2,
            2 + text[..value.1].encode_utf16().count() * 2,
        )
    } else {
        let bom = if encoding.bom { 3 } else { 0 };
        (bom + value.0, bom + value.1)
    }
}
fn encoded_written<'a>(text: &'a str, encoding: &EncodingCase) -> Written<'a> {
    let (full, body) = if text.contains("readonly λ?: number") {
        ("readonly λ?: number", "{ readonly λ?: number }")
    } else {
        ("readonly λ?: string", "{ readonly λ?: string }")
    };
    let mut expected = written(text, "λ", full, body, false);
    expected.name_range = physical(text, expected.name_range, encoding);
    expected.full = physical(text, expected.full, encoding);
    expected.body = physical(text, expected.body, encoding);
    expected
}

#[test]
fn source_type_shapes_preserve_encoded_sources_exact_floors_and_body_edit_identity() {
    let text = "// Δ🙂\r\nconst value = consume<{ readonly λ?: number }>();\r\nfunction healthy() { return 1; }\r\n";
    for encoding in [
        EncodingCase {
            label: "utf-8",
            little: None,
            bom: false,
        },
        EncodingCase {
            label: "utf-8",
            little: None,
            bom: true,
        },
        EncodingCase {
            label: "utf-16le",
            little: Some(true),
            bom: true,
        },
        EncodingCase {
            label: "utf-16be",
            little: Some(false),
            bom: true,
        },
    ] {
        let selected = case("src/encoded-shape.ts");
        let raw = encoded(text, &encoding);
        let fixture = Fixture::new(selected, &raw);
        let native = Arc::new(provider());
        let frontend = analyzer(&native, selected);
        let budget = limits();
        let encoding_id = EncodingId::new(encoding.label).unwrap();
        let request = input(&fixture, selected, encoding_id.clone(), &budget);
        let required = native
            .required_syntax_fact_count(&request.to_parse_request(), &deadline())
            .unwrap();
        assert!(required > 1);
        let exact = limits_with_syntax_records(required);
        let request = input(&fixture, selected, encoding_id.clone(), &exact);
        let (fresh, artifact) = frontend
            .analyze_and_capture(
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let parsed = execute_parse(
            native.as_ref(),
            &request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let expected = encoded_written(text, &encoding);
        let ids = assert_written(&fixture, &parsed, &fresh, &expected);
        validate_ir_document(fresh.document(), exact.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            required
        );
        let next = fixture.next_generation();
        let next_request = input(&next, selected, encoding_id.clone(), &exact);
        let replay = frontend
            .analyze_from_artifact(
                &next_request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let next_parsed = execute_parse(
            native.as_ref(),
            &next_request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        assert_eq!(assert_written(&next, &next_parsed, &replay, &expected), ids);
        assert!(
            replay
                .document()
                .occurrences
                .iter()
                .all(|site| site.source.generation() == next.source.generation())
        );
        let edited = text
            .replace("readonly λ?: number", "readonly λ?: string")
            .replace("return 1", "/* independent body edit */ return 2");
        let changed = fixture.rewrite(&encoded(&edited, &encoding));
        let changed_request = input(&changed, selected, encoding_id.clone(), &budget);
        let changed_parsed = execute_parse(
            native.as_ref(),
            &changed_request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let changed_output = analyze(&frontend, &changed_request, &ExtensionSupport::default());
        assert_eq!(
            assert_written(
                &changed,
                &changed_parsed,
                &changed_output,
                &encoded_written(&edited, &encoding)
            ),
            ids
        );
        let short = limits_with_syntax_records(required - 1);
        let error = frontend
            .analyze_and_capture(
                &input(&fixture, selected, encoding_id, &short),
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
            frontend.analyze_from_artifact(
                &request,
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
