//! Pure-intersection annotation properties keep the actual named Parameter carrier.
//! Every whole source and all five existing owners precede the missing-field probe.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse, structural_entity_kind,
};
use rootlight_ir::{ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind, OccurrenceRecord};
use std::{
    collections::BTreeSet,
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

struct Original {
    path: &'static str,
    bytes: &'static [u8],
    length: usize,
    crlf: usize,
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "packages/compiler-sfc/src/babelUtils.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_parameter_intersection_properties/packages/compiler-sfc/src/babelUtils.ts"
        ),
        length: 11162,
        crlf: 423,
    },
    Original {
        path: "packages/server-renderer/test/compile-with-webpack.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_parameter_intersection_properties/packages/server-renderer/test/compile-with-webpack.ts"
        ),
        length: 1963,
        crlf: 73,
    },
    Original {
        path: "src/platforms/web/runtime/components/transition-group.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_parameter_intersection_properties/src/platforms/web/runtime/components/transition-group.ts"
        ),
        length: 6549,
        crlf: 204,
    },
    Original {
        path: "types/v3-define-component.d.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_generic_type_parameter_uses/v3-define-component.d.ts"
        ),
        length: 5023,
        crlf: 201,
    },
];
struct Parameter {
    file: usize,
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    native_kind: &'static str,
    annotation: (usize, usize),
    intersection: (usize, usize),
    object: (usize, usize),
    parameters: (usize, usize),
    callable: (usize, usize),
    callable_kind: &'static str,
    callable_name: &'static str,
    callable_name_span: (usize, usize),
    declaration_label: &'static str,
    scope_label: &'static str,
    implementation: Option<(usize, usize)>,
    raw_header: &'static str,
    field_name: &'static str,
    field_name_span: (usize, usize),
    field_full: (usize, usize),
    field_text: &'static str,
}
const PARAMETERS: &[Parameter] = &[
    Parameter {
        file: 0,
        name: "node",
        name_span: (5625, 5629),
        full: (5625, 5664),
        native_kind: "required_parameter",
        annotation: (5629, 5664),
        intersection: (5631, 5664),
        object: (5638, 5664),
        parameters: (5620, 5726),
        callable: (5592, 5976),
        callable_kind: "function_declaration",
        callable_name: "markScopeIdentifier",
        callable_name_span: (5601, 5620),
        declaration_label: "typescript.function.declaration",
        scope_label: "typescript.function.scope",
        implementation: Some((5727, 5976)),
        raw_header: "function markScopeIdentifier(\r\n  node: Node & { scopeIds?: Set<string> },\r\n  child: Identifier,\r\n  knownIds: Record<string, number>\r\n) ",
        field_name: "scopeIds",
        field_name_span: (5640, 5648),
        field_full: (5640, 5662),
        field_text: "scopeIds?: Set<string>",
    },
    Parameter {
        file: 1,
        name: "options",
        name_span: (1256, 1263),
        full: (1256, 1304),
        native_kind: "optional_parameter",
        annotation: (1264, 1304),
        intersection: (1266, 1304),
        object: (1282, 1304),
        parameters: (1234, 1307),
        callable: (1192, 1961),
        callable_kind: "function_declaration",
        callable_name: "createWebpackBundleRenderer",
        callable_name_span: (1207, 1234),
        declaration_label: "typescript.function.declaration",
        scope_label: "typescript.function.scope",
        implementation: Some((1308, 1961)),
        raw_header: "async function createWebpackBundleRenderer(\r\n  file: string,\r\n  options?: RenderOptions & { asBundle?: boolean }\r\n) ",
        field_name: "asBundle",
        field_name_span: (1284, 1292),
        field_full: (1284, 1302),
        field_text: "asBundle?: boolean",
    },
    Parameter {
        file: 2,
        name: "c",
        name_span: (5837, 5838),
        full: (5837, 5909),
        native_kind: "required_parameter",
        annotation: (5838, 5909),
        intersection: (5840, 5909),
        object: (5856, 5909),
        parameters: (5832, 5912),
        callable: (5809, 6079),
        callable_kind: "function_declaration",
        callable_name: "callPendingCbs",
        callable_name_span: (5818, 5832),
        declaration_label: "typescript.function.declaration",
        scope_label: "typescript.function.scope",
        implementation: Some((5913, 6079)),
        raw_header: "function callPendingCbs(\r\n  c: VNodeWithData & { elm?: { _moveCb?: Function; _enterCb?: Function } }\r\n) ",
        field_name: "elm",
        field_name_span: (5858, 5861),
        field_full: (5858, 5907),
        field_text: "elm?: { _moveCb?: Function; _enterCb?: Function }",
    },
    Parameter {
        file: 3,
        name: "options",
        name_span: (2006, 2013),
        full: (2006, 2179),
        native_kind: "required_parameter",
        annotation: (2013, 2179),
        intersection: (2015, 2179),
        object: (2015, 2037),
        parameters: (2001, 2182),
        callable: (1674, 2248),
        callable_kind: "function_signature",
        callable_name: "defineComponent",
        callable_name_span: (1683, 1698),
        declaration_label: "typescript.function_signature.declaration",
        scope_label: "typescript.function_signature.scope",
        implementation: None,
        raw_header: "function defineComponent<\r\n  RawBindings,\r\n  D = {},\r\n  C extends ComputedOptions = {},\r\n  M extends MethodOptions = {},\r\n  Mixin extends ComponentOptionsMixin = ComponentOptionsMixin,\r\n  Extends extends ComponentOptionsMixin = ComponentOptionsMixin,\r\n  Emits extends EmitsOptions = {},\r\n  EmitsNames extends string = string\r\n>(\r\n  options: { functional?: never } & ComponentOptionsWithoutProps<\r\n    {},\r\n    RawBindings,\r\n    D,\r\n    C,\r\n    M,\r\n    Mixin,\r\n    Extends,\r\n    Emits,\r\n    EmitsNames\r\n  >\r\n): DefineComponent<{}, RawBindings, D, C, M, Mixin, Extends, Emits>",
        field_name: "functional",
        field_name_span: (2017, 2027),
        field_full: (2017, 2035),
        field_text: "functional?: never",
    },
    Parameter {
        file: 3,
        name: "options",
        name_span: (2867, 2874),
        full: (2867, 3049),
        native_kind: "required_parameter",
        annotation: (2874, 3049),
        intersection: (2876, 3049),
        object: (2876, 2898),
        parameters: (2862, 3052),
        callable: (2430, 3181),
        callable_kind: "function_signature",
        callable_name: "defineComponent",
        callable_name_span: (2439, 2454),
        declaration_label: "typescript.function_signature.declaration",
        scope_label: "typescript.function_signature.scope",
        implementation: None,
        raw_header: "function defineComponent<\r\n  PropNames extends string,\r\n  RawBindings = {},\r\n  D = {},\r\n  C extends ComputedOptions = {},\r\n  M extends MethodOptions = {},\r\n  Mixin extends ComponentOptionsMixin = ComponentOptionsMixin,\r\n  Extends extends ComponentOptionsMixin = ComponentOptionsMixin,\r\n  Emits extends EmitsOptions = {},\r\n  EmitsNames extends string = string,\r\n  PropsOptions extends ComponentPropsOptions = ComponentPropsOptions\r\n>(\r\n  options: { functional?: never } & ComponentOptionsWithArrayProps<\r\n    PropNames,\r\n    RawBindings,\r\n    D,\r\n    C,\r\n    M,\r\n    Mixin,\r\n    Extends,\r\n    Emits,\r\n    EmitsNames\r\n  >\r\n): DefineComponent<\r\n  Readonly<{ [key in PropNames]?: any }>,\r\n  RawBindings,\r\n  D,\r\n  C,\r\n  M,\r\n  Mixin,\r\n  Extends,\r\n  Emits\r\n>",
        field_name: "functional",
        field_name_span: (2878, 2888),
        field_full: (2878, 2896),
        field_text: "functional?: never",
    },
];

fn case(original: &Original) -> LanguageCase {
    LanguageCase {
        path: original.path,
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

fn definition<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    name: &str,
    kind: EntityKind,
    name_range: (usize, usize),
    evidence_range: (usize, usize),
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
    source(
        site.evidence.source.as_ref().unwrap(),
        fixture,
        evidence_range,
    );
    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("written Definition resolves to its actual entity")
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
    source(
        entity.evidence.source.as_ref().unwrap(),
        fixture,
        evidence_range,
    );
    (site, entity)
}

fn owned(
    fixture: &Fixture,
    output: &AnalysisOutput,
    site: &OccurrenceRecord,
    entity: &EntityRecord,
    parent: SymbolId,
    evidence_range: (usize, usize),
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
    assert_eq!(edges.len(), 1, "one source-owned Contains relation");
    source(
        edges[0].evidence.source.as_ref().unwrap(),
        fixture,
        evidence_range,
    );
}

fn direct_tree(original: &Original) -> Tree {
    assert_eq!(original.bytes.len(), original.length);
    assert_eq!(
        original
            .bytes
            .windows(2)
            .filter(|pair| *pair == b"\r\n")
            .count(),
        original.crlf
    );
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
            &mut |offset, _| &original.bytes[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .expect("bounded independent native parse of each whole original");
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, original.length));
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

fn frame(original: &Original) -> (Fixture, ParseOutput, AnalysisOutput) {
    let fixture = Fixture::new(case(original), original.bytes);
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case(original), &budget);
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    let output = execute_analysis(
        &analyzer(&native, case(original)),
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
    assert_eq!(fixture.source.content_hash(), content_hash(original.bytes));
    assert_eq!(output.document().files.len(), 1);
    let file = &output.document().files[0];
    assert_eq!(file.path, original.path);
    assert_eq!(file.content_hash, fixture.source.content_hash());
    assert_eq!(file.evidence.source.as_ref(), Some(&fixture.source));
    let modules = output
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Module
                && entity.evidence.source.as_ref() == Some(&fixture.source)
        })
        .collect::<Vec<_>>();
    assert_eq!(modules.len(), 1, "one actual whole-source Module");
    (fixture, parsed, output)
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

fn ancestors<'a>(parsed: &'a ParseOutput, fact: &'a SyntaxFact) -> Vec<&'a SyntaxFact> {
    let mut result = Vec::new();
    let mut current = fact;
    while let Some(parent) = current.parent() {
        assert!(
            result.len() < parsed.facts().len(),
            "native ancestry is acyclic"
        );
        let next = parsed
            .facts()
            .iter()
            .find(|fact| fact.local_id() == parent)
            .unwrap();
        assert!(next.depth() < current.depth());
        assert_eq!(next.span().file(), current.span().file());
        assert!(next.span().start_byte() <= current.span().start_byte());
        assert!(next.span().end_byte() >= current.span().end_byte());
        result.push(next);
        current = next;
    }
    result
}

fn actual_container(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    declaration: &SyntaxFact,
    entity: &EntityRecord,
) -> SymbolId {
    let Some(ContainerRef::Entity(parent)) = entity.container else {
        panic!("the actual Parameter retains an existing materialized Entity container")
    };
    let semantic = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.id == parent)
        .unwrap();
    let evidence = semantic.evidence.source.as_ref().unwrap();
    assert_eq!(evidence.repository(), fixture.source.repository());
    assert_eq!(evidence.generation(), fixture.source.generation());
    assert_eq!(evidence.content_hash(), fixture.source.content_hash());
    let chain = ancestors(parsed, declaration);
    let matching = chain
        .iter()
        .filter(|fact| {
            structural_entity_kind(fact) == Some(semantic.kind) && fact.span() == evidence.span()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        matching.len(),
        1,
        "the actual semantic parent has exact native ancestor evidence"
    );
    let mut current = semantic;
    let mut seen = BTreeSet::new();
    loop {
        assert!(seen.insert(current.id));
        match current.container {
            Some(ContainerRef::Entity(id)) => {
                current = output
                    .document()
                    .entities
                    .iter()
                    .find(|entity| entity.id == id)
                    .unwrap();
            }
            Some(ContainerRef::File(file)) => {
                assert_eq!(file, fixture.source.span().file());
                assert_eq!(current.kind, EntityKind::Module);
                assert_eq!(current.evidence.source.as_ref(), Some(&fixture.source));
                break;
            }
            _ => panic!("actual semantic ancestry is rooted in the source Module"),
        }
    }
    parent
}

fn geometry(trees: &[Tree]) {
    assert_eq!(ORIGINALS.len(), 4);
    assert_eq!(
        ORIGINALS.iter().map(|info| info.length).sum::<usize>(),
        24_697
    );
    assert_eq!(PARAMETERS.len(), 5);
    let mut required = 0;
    let mut optional = 0;
    for expected in PARAMETERS {
        let tree = &trees[expected.file];
        let raw = ORIGINALS[expected.file].bytes;
        let parameter = node(tree, expected.full, expected.native_kind);
        let name = node(tree, expected.name_span, "identifier");
        let annotation = node(tree, expected.annotation, "type_annotation");
        let intersection = node(tree, expected.intersection, "intersection_type");
        let object = node(tree, expected.object, "object_type");
        let parameters = node(tree, expected.parameters, "formal_parameters");
        let callable = node(tree, expected.callable, expected.callable_kind);
        let callable_name = node(tree, expected.callable_name_span, "identifier");
        assert_eq!(parameter.child_by_field_name("pattern"), Some(name));
        assert_eq!(name.parent(), Some(parameter));
        assert_eq!(parameter.start_byte(), name.start_byte());
        assert_eq!(parameter.child_by_field_name("type"), Some(annotation));
        assert!(parameter.child_by_field_name("value").is_none());
        assert_eq!(annotation.parent(), Some(parameter));
        assert_eq!(annotation.named_child_count(), 1);
        assert_eq!(annotation.named_child(0), Some(intersection));
        assert_eq!(intersection.parent(), Some(annotation));
        assert_eq!(object.parent(), Some(intersection));
        assert_eq!(parameter.parent(), Some(parameters));
        assert_eq!(parameters.parent(), Some(callable));
        assert_eq!(callable.child_by_field_name("parameters"), Some(parameters));
        assert_eq!(callable.child_by_field_name("name"), Some(callable_name));
        assert_eq!(&raw[name.byte_range()], expected.name.as_bytes());
        assert_eq!(
            &raw[callable_name.byte_range()],
            expected.callable_name.as_bytes()
        );
        let header_end = if let Some(full) = expected.implementation {
            let implementation = node(tree, full, "statement_block");
            assert_eq!(callable.child_by_field_name("body"), Some(implementation));
            assert!(expected.parameters.1 <= full.0 && full.1 == expected.callable.1);
            full.0
        } else {
            assert!(callable.child_by_field_name("body").is_none());
            expected.callable.1
        };
        assert_eq!(
            &raw[expected.callable.0..header_end],
            expected.raw_header.as_bytes()
        );
        assert_eq!(object.child(0).unwrap().kind(), "{");
        let last = u32::try_from(object.child_count().checked_sub(1).unwrap()).unwrap();
        assert_eq!(object.child(last).unwrap().kind(), "}");
        let field = node(tree, expected.field_full, "property_signature");
        let field_name = node(tree, expected.field_name_span, "property_identifier");
        assert_eq!(field.parent(), Some(object));
        assert_eq!(field.child_by_field_name("name"), Some(field_name));
        assert_eq!(
            &raw[field_name.byte_range()],
            expected.field_name.as_bytes()
        );
        assert_eq!(&raw[field.byte_range()], expected.field_text.as_bytes());
        assert!(raw[expected.field_name_span.1..expected.field_full.1].starts_with(b"?"));
        match expected.native_kind {
            "required_parameter" => required += 1,
            "optional_parameter" => optional += 1,
            _ => panic!("only the selected simple parameter kinds"),
        }
    }
    assert_eq!((required, optional), (4, 1));
}

fn whole_module<'a>(
    fixture: &Fixture,
    parsed: &'a ParseOutput,
    output: &'a AnalysisOutput,
) -> (&'a SyntaxFact, &'a EntityRecord) {
    let modules = output
        .document()
        .entities
        .iter()
        .filter(|record| {
            record.kind == EntityKind::Module
                && record.evidence.source.as_ref() == Some(&fixture.source)
        })
        .collect::<Vec<_>>();
    assert_eq!(modules.len(), 1);
    assert_eq!(
        modules[0].container,
        Some(ContainerRef::File(fixture.source.span().file()))
    );
    let native = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Module && fact.span() == fixture.source.span()
        })
        .collect::<Vec<_>>();
    assert_eq!(native.len(), 1);
    let root = parsed
        .facts()
        .iter()
        .filter(|fact| Some(fact.local_id()) == native[0].parent())
        .collect::<Vec<_>>();
    assert_eq!(root.len(), 1);
    assert_eq!(root[0].kind(), SyntaxFactKind::Root);
    assert_eq!(root[0].span(), fixture.source.span());
    assert_eq!(root[0].parent(), None);
    (native[0], modules[0])
}

fn own_signature(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    function: SymbolId,
    declaration: &SyntaxFact,
    expected: &Parameter,
) {
    let native = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Signature,
        "typescript.parameters.signature",
        expected.parameters,
    );
    assert_eq!(native.parent(), Some(declaration.local_id()));
    let mut signatures = Vec::new();
    for envelope in &output.document().extensions {
        if envelope.namespace != rootlight_ir::LEXICAL_EXTENSION_NAMESPACE {
            continue;
        }
        let logical = match envelope.version.as_str() {
            rootlight_ir::LEXICAL_SUMMARY_BATCH_VERSION => {
                rootlight_ir::decode_lexical_summary_batch_envelope(envelope).unwrap()
            }
            rootlight_ir::LEXICAL_SIGNATURE_BATCH_VERSION => {
                rootlight_ir::decode_lexical_signature_batch_envelope(envelope).unwrap()
            }
            _ => vec![envelope.clone()],
        };
        for child in logical {
            let evidence = rootlight_ir::decode_lexical_evidence_envelope(&child).unwrap();
            if evidence.kind() == LexicalEvidenceKind::Signature
                && evidence.subject() == FactRef::Entity(function)
            {
                assert!(!evidence.is_truncated());
                source(
                    child.evidence.source.as_ref().unwrap(),
                    fixture,
                    expected.parameters,
                );
                signatures.push(evidence.text().to_owned());
            }
        }
    }
    assert_eq!(
        signatures.len(),
        1,
        "one actual Function-owned formal-parameter Signature"
    );
    assert_eq!(
        signatures[0].as_bytes(),
        &ORIGINALS[expected.file].bytes[expected.parameters.0..expected.parameters.1]
    );
    assert!(
        !output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "signature-capture-unavailable"
                && gap.source.span() == span(fixture, expected.callable))
    );
}

#[test]
fn whole_original_intersections_keep_written_properties_under_actual_parameters() {
    let trees = ORIGINALS.iter().map(direct_tree).collect::<Vec<_>>();
    geometry(&trees);
    let frames = ORIGINALS.iter().map(frame).collect::<Vec<_>>();
    let mut parameters = Vec::new();
    let mut parameter_ids = BTreeSet::new();
    let mut parameter_definitions = BTreeSet::new();
    let mut functions = BTreeSet::new();
    let mut scopes = BTreeSet::new();
    for expected in PARAMETERS {
        let (fixture, parsed, output) = &frames[expected.file];
        let (native_module, module) = whole_module(fixture, parsed, output);
        let function_declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            expected.declaration_label,
            expected.callable,
        );
        assert_eq!(
            structural_entity_kind(function_declaration),
            Some(EntityKind::Function)
        );
        let scope = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Scope,
            expected.scope_label,
            expected.callable,
        );
        assert_eq!(function_declaration.parent(), Some(scope.local_id()));
        assert_eq!(scope.parent(), Some(native_module.local_id()));
        let native_name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            "typescript.identifier.definition",
            expected.callable_name_span,
        );
        assert_eq!(native_name.parent(), Some(function_declaration.local_id()));
        assert_eq!(
            parsed
                .facts()
                .iter()
                .filter(
                    |fact| fact.parent() == Some(function_declaration.local_id())
                        && fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str().ends_with(".definition")
                )
                .count(),
            1
        );
        let (site, function) = definition(
            fixture,
            output,
            expected.callable_name,
            EntityKind::Function,
            expected.callable_name_span,
            expected.callable,
        );
        assert_eq!(site.syntax_kind, "typescript.identifier.definition");
        owned(
            fixture,
            output,
            site,
            function,
            module.id,
            expected.callable,
        );
        own_signature(
            fixture,
            parsed,
            output,
            function.id,
            function_declaration,
            expected,
        );
        assert!(
            functions.insert(function.id),
            "each actual named Function remains distinct"
        );
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.parameter.declaration",
            expected.name_span,
        );
        assert_eq!(
            structural_entity_kind(declaration),
            Some(EntityKind::Parameter)
        );
        assert_eq!(declaration.parent(), Some(function_declaration.local_id()));
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            "typescript.identifier.definition",
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
        assert_eq!(
            parsed
                .facts()
                .iter()
                .filter(|fact| fact.parent() == Some(declaration.local_id())
                    && fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str().ends_with(".definition"))
                .count(),
            1
        );
        let chain = ancestors(parsed, declaration);
        let nearest_scope = chain
            .iter()
            .find(|fact| fact.kind() == SyntaxFactKind::Scope)
            .unwrap();
        assert_eq!(nearest_scope.local_id(), scope.local_id());
        assert!(
            chain
                .iter()
                .any(|fact| fact.local_id() == native_module.local_id())
        );
        let root = chain.last().unwrap();
        assert_eq!(root.kind(), SyntaxFactKind::Root);
        assert_eq!(root.span(), fixture.source.span());
        assert_eq!(root.parent(), None);
        let (site, parameter) = definition(
            fixture,
            output,
            expected.name,
            EntityKind::Parameter,
            expected.name_span,
            expected.name_span,
        );
        assert_eq!(site.syntax_kind, "typescript.identifier.definition");
        let actual = actual_container(fixture, parsed, output, declaration, parameter);
        assert_eq!(
            actual, function.id,
            "the materialized native ancestor is this exact authored Function"
        );
        owned(fixture, output, site, parameter, actual, expected.name_span);
        assert!(
            parameter_ids.insert(parameter.id),
            "distinct Parameter scopes cannot coalesce by spelling"
        );
        assert!(parameter_definitions.insert(site.id));
        assert!(scopes.insert((expected.file, scope.local_id())));
        parameters.push(parameter.id);
    }
    assert_eq!(
        (
            functions.len(),
            parameter_ids.len(),
            scopes.len(),
            parameter_definitions.len()
        ),
        (5, 5, 5, 5)
    );

    // All five actual Parameter and Function carriers precede the first missing Field.
    let mut fields = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for (index, expected) in PARAMETERS.iter().enumerate() {
        let (fixture, parsed, output) = &frames[expected.file];
        let (site, field) = definition(
            fixture,
            output,
            expected.field_name,
            EntityKind::Field,
            expected.field_name_span,
            expected.field_full,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.parameter_field.property_identifier.definition"
        );
        owned(
            fixture,
            output,
            site,
            field,
            parameters[index],
            expected.field_full,
        );
        assert!(fields.insert(field.id));
        assert!(definitions.insert(site.id));
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            expected.field_full,
        );
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            "typescript.parameter_field.property_identifier.definition",
            expected.field_name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
        let owner = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.parameter.declaration",
            expected.name_span,
        );
        assert_eq!(
            declaration.parent(),
            owner.parent(),
            "raw siblings keep the full enclosing callable"
        );
        assert_ne!(
            declaration.parent(),
            Some(owner.local_id()),
            "a short NAME cannot contain the annotation Field"
        );
        let nearest = ancestors(parsed, declaration)
            .into_iter()
            .find(|fact| fact.kind() == SyntaxFactKind::Scope)
            .unwrap();
        assert_eq!(nearest.syntax_kind().as_str(), expected.scope_label);
        assert_eq!(nearest.span(), span(fixture, expected.callable));
    }
    assert_eq!((fields.len(), definitions.len()), (5, 5));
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

fn scoped_range(text: &str, owner: &str, fragment: &str) -> (usize, usize) {
    let full = written_range(text, owner);
    assert_eq!(
        owner.matches(fragment).count(),
        1,
        "unique fragment inside its exact written Function"
    );
    let start = full.0 + owner.find(fragment).unwrap();
    (start, start + fragment.len())
}

struct WrittenParameterField {
    parameter: &'static str,
    parameter_name: &'static str,
    callable: &'static str,
    callable_kind: &'static str,
    name: &'static str,
    property: &'static str,
}

fn parameter_control_field(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    expected: &WrittenParameterField,
    utf16: bool,
) -> (SymbolId, SymbolId) {
    let physical = |range| physical_range(text, range, utf16);
    let parameter_range = written_range(text, expected.parameter);
    let name_range = scoped_range(text, expected.parameter, expected.parameter_name);
    let property_range = scoped_range(text, expected.parameter, expected.property);
    assert_eq!(expected.property.matches(expected.name).count(), 1);
    let field_start = property_range.0 + expected.property.find(expected.name).unwrap();
    let field_name = (field_start, field_start + expected.name.len());
    let callable_range = written_range(text, expected.callable);
    let parameter_declaration = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.parameter.declaration",
        physical(name_range),
    );
    let metadata = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Signature,
        "typescript.parameter_field_owner.signature",
        physical(parameter_range),
    );
    assert_eq!(metadata.parent(), parameter_declaration.parent());
    assert_eq!(
        metadata.span().start_byte(),
        parameter_declaration.span().start_byte()
    );
    let (parameter_site, parameter) = definition(
        fixture,
        output,
        expected.parameter_name,
        EntityKind::Parameter,
        physical(name_range),
        physical(name_range),
    );
    assert_eq!(
        parameter_site.syntax_kind,
        "typescript.identifier.definition"
    );
    let parent = actual_container(fixture, parsed, output, parameter_declaration, parameter);
    owned(
        fixture,
        output,
        parameter_site,
        parameter,
        parent,
        physical(name_range),
    );
    let (site, field) = definition(
        fixture,
        output,
        expected.name,
        EntityKind::Field,
        physical(field_name),
        physical(property_range),
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.parameter_field.property_identifier.definition"
    );
    owned(
        fixture,
        output,
        site,
        field,
        parameter.id,
        physical(property_range),
    );
    let declaration = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        physical(property_range),
    );
    assert_eq!(declaration.parent(), metadata.parent());
    assert_ne!(declaration.parent(), Some(parameter_declaration.local_id()));
    let name = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Occurrence,
        &site.syntax_kind,
        physical(field_name),
    );
    assert_eq!(name.parent(), Some(declaration.local_id()));
    let scope_label = match expected.callable_kind {
        "function_declaration" => "typescript.function.scope",
        "function_signature" => "typescript.function_signature.scope",
        _ => "typescript.lambda.scope",
    };
    let scope = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Scope,
        scope_label,
        physical(callable_range),
    );
    let chain = ancestors(parsed, declaration);
    assert_eq!(
        chain
            .iter()
            .find(|fact| fact.kind() == SyntaxFactKind::Scope)
            .unwrap()
            .local_id(),
        scope.local_id()
    );
    if !utf16 {
        let tree = control_tree(text, fixture.relative.as_str().ends_with(".tsx"));
        let callable = node(&tree, callable_range, expected.callable_kind);
        assert!(!callable.has_error());
        let parameters = callable.child_by_field_name("parameters").unwrap();
        let parameter_node = tree
            .root_node()
            .named_descendant_for_byte_range(parameter_range.0, parameter_range.1)
            .unwrap();
        assert!(matches!(
            parameter_node.kind(),
            "required_parameter" | "optional_parameter"
        ));
        assert_eq!(
            (parameter_node.start_byte(), parameter_node.end_byte()),
            parameter_range
        );
        assert_eq!(parameter_node.parent(), Some(parameters));
        if matches!(
            expected.callable_kind,
            "function_declaration" | "function_signature"
        ) {
            let callable_name = callable.child_by_field_name("name").unwrap();
            let callable_name_range = (callable_name.start_byte(), callable_name.end_byte());
            let name = &text[callable_name_range.0..callable_name_range.1];
            let (_, function) = definition(
                fixture,
                output,
                name,
                EntityKind::Function,
                callable_name_range,
                callable_range,
            );
            assert_eq!(parameter.container, Some(ContainerRef::Entity(function.id)));
            let mut signatures = Vec::new();
            for envelope in &output.document().extensions {
                if envelope.namespace != rootlight_ir::LEXICAL_EXTENSION_NAMESPACE {
                    continue;
                }
                let logical = match envelope.version.as_str() {
                    rootlight_ir::LEXICAL_SUMMARY_BATCH_VERSION => {
                        rootlight_ir::decode_lexical_summary_batch_envelope(envelope).unwrap()
                    }
                    rootlight_ir::LEXICAL_SIGNATURE_BATCH_VERSION => {
                        rootlight_ir::decode_lexical_signature_batch_envelope(envelope).unwrap()
                    }
                    _ => vec![envelope.clone()],
                };
                for child in logical {
                    let lexical = rootlight_ir::decode_lexical_evidence_envelope(&child).unwrap();
                    if lexical.kind() == LexicalEvidenceKind::Signature
                        && lexical.subject() == FactRef::Entity(function.id)
                    {
                        assert!(!lexical.is_truncated());
                        let text = lexical.text().to_owned();
                        signatures.push((child, text));
                    }
                }
            }
            assert_eq!(
                signatures.len(),
                1,
                "metadata cannot replace or conflict with the real callable header"
            );
            assert_eq!(
                signatures[0].1.as_bytes(),
                &text.as_bytes()[parameters.byte_range()]
            );
            source(
                signatures[0].0.evidence.source.as_ref().unwrap(),
                fixture,
                (parameters.start_byte(), parameters.end_byte()),
            );
        }
    }
    (parameter.id, field.id)
}

#[test]
fn parameter_intersections_keep_actual_named_owners_and_bindings() {
    const FIRST: &str = "function first<T>(options: Base<T> & { readonly same?: T; count: number }) { return options.count; }";
    const SIGNED: &str = "function signed(options?: { same: boolean } & Tail<string>): void;";
    const MULTIPLE: &str =
        "function multiple(options: { left: string } & Middle & { right?: number }) {}";
    const OPAQUE: &str =
        "function opaque(options: Container<{ peer: string }> & { owned: number }) {}";
    const DIRECT: &str = "const direct = (range: { retained: boolean }) => range.retained;";
    let expected = [
        WrittenParameterField {
            parameter: "options: Base<T> & { readonly same?: T; count: number }",
            parameter_name: "options",
            callable: FIRST,
            callable_kind: "function_declaration",
            name: "same",
            property: "readonly same?: T",
        },
        WrittenParameterField {
            parameter: "options: Base<T> & { readonly same?: T; count: number }",
            parameter_name: "options",
            callable: FIRST,
            callable_kind: "function_declaration",
            name: "count",
            property: "count: number",
        },
        WrittenParameterField {
            parameter: "options?: { same: boolean } & Tail<string>",
            parameter_name: "options",
            callable: SIGNED,
            callable_kind: "function_signature",
            name: "same",
            property: "same: boolean",
        },
        WrittenParameterField {
            parameter: "options: { left: string } & Middle & { right?: number }",
            parameter_name: "options",
            callable: MULTIPLE,
            callable_kind: "function_declaration",
            name: "left",
            property: "left: string",
        },
        WrittenParameterField {
            parameter: "options: { left: string } & Middle & { right?: number }",
            parameter_name: "options",
            callable: MULTIPLE,
            callable_kind: "function_declaration",
            name: "right",
            property: "right?: number",
        },
        WrittenParameterField {
            parameter: "options: Container<{ peer: string }> & { owned: number }",
            parameter_name: "options",
            callable: OPAQUE,
            callable_kind: "function_declaration",
            name: "owned",
            property: "owned: number",
        },
        WrittenParameterField {
            parameter: "range: { retained: boolean }",
            parameter_name: "range",
            callable: "(range: { retained: boolean }) => range.retained",
            callable_kind: "arrow_function",
            name: "retained",
            property: "retained: boolean",
        },
    ];
    for (path, suffix) in [
        ("src/parameter-intersections.ts", ""),
        (
            "src/parameter-intersections.tsx",
            "const view = <span />;\n",
        ),
    ] {
        let text = format!(
            "{FIRST}\ndeclare {SIGNED}\n{MULTIPLE}\n{OPAQUE}\n{DIRECT}\nfirst({{ same: 'ok', count: 1 }});\n{suffix}"
        );
        let selected = control_case(path);
        let tree = control_tree(&text, path.ends_with("tsx"));
        assert!(!tree.root_node().has_error());
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let mut owners = BTreeSet::new();
        let mut fields = BTreeSet::new();
        let mut identities = Vec::new();
        for field in &expected {
            let ids = parameter_control_field(&fixture, &parsed, &output, &text, field, false);
            owners.insert(ids.0);
            assert!(fields.insert(ids.1));
            identities.push(ids);
            if field.callable_kind != "arrow_function" {
                let full = written_range(&text, field.parameter);
                let parameter = tree
                    .root_node()
                    .named_descendant_for_byte_range(full.0, full.1)
                    .unwrap();
                let annotation = parameter.child_by_field_name("type").unwrap();
                assert_eq!(
                    annotation.named_child(0).unwrap().kind(),
                    "intersection_type"
                );
                let property = node(
                    &tree,
                    scoped_range(&text, field.parameter, field.property),
                    "property_signature",
                );
                let mut value = property.parent().unwrap();
                assert_eq!(value.kind(), "object_type");
                while value
                    .parent()
                    .is_some_and(|parent| parent.kind() == "intersection_type")
                {
                    value = value.parent().unwrap();
                }
                assert_eq!(value.parent(), Some(annotation));
                assert_eq!(value.end_byte(), parameter.end_byte());
            }
        }
        assert_eq!((owners.len(), fields.len()), (5, 7));
        assert_ne!(identities[0].0, identities[2].0);
        assert_ne!(identities[0].1, identities[2].1);
        let call = written_range(&text, "first({ same: 'ok', count: 1 })");
        assert_eq!(
            output
                .document()
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::CallSite
                    && site.source.span() == span(&fixture, (call.0, call.0 + 5)))
                .count(),
            1
        );
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture, &parsed, &output, "peer", 1,
        );
        let shifted = format!("// source prefix\n{text}");
        let moved = Fixture::new(selected, shifted.as_bytes());
        let (moved_parse, moved_output) = control_frame(&moved, selected);
        for (field, ids) in expected.iter().zip(&identities) {
            assert_eq!(
                parameter_control_field(
                    &moved,
                    &moved_parse,
                    &moved_output,
                    &shifted,
                    field,
                    false
                ),
                *ids
            );
        }
        let edited = text.replace("same: boolean", "same: string");
        let changed = Fixture::new(selected, edited.as_bytes());
        let (changed_parse, changed_output) = control_frame(&changed, selected);
        let current = WrittenParameterField {
            parameter: "options?: { same: string } & Tail<string>",
            parameter_name: "options",
            callable: "function signed(options?: { same: string } & Tail<string>): void;",
            callable_kind: "function_signature",
            name: "same",
            property: "same: string",
        };
        parameter_control_field(
            &changed,
            &changed_parse,
            &changed_output,
            &edited,
            &current,
            false,
        );
    }
}

fn refused_intersection_parameter_shapes() {
    let method = "method(arg: Base & { hidden: string }) {}";
    let text = format!("class Wrong {{ {method} }}\n");
    let selected = control_case("src/supported-method-intersection.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    let full = written_range(&text, method);
    let (method_site, method_entity) = definition(
        &fixture,
        &output,
        "method",
        EntityKind::Method,
        (full.0, full.0 + 6),
        full,
    );
    assert_eq!(
        method_site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    let method_decl = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.method.declaration",
        full,
    );
    let scope = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Scope,
        "typescript.method.scope",
        full,
    );
    assert_eq!(method_decl.parent(), Some(scope.local_id()));
    let parent = actual_container(&fixture, &parsed, &output, method_decl, method_entity);
    owned(&fixture, &output, method_site, method_entity, parent, full);
    let parameter = written_range(&text, "arg: Base & { hidden: string }");
    let name = (parameter.0, parameter.0 + 3);
    let (param_site, param_entity) =
        definition(&fixture, &output, "arg", EntityKind::Parameter, name, name);
    owned(
        &fixture,
        &output,
        param_site,
        param_entity,
        method_entity.id,
        name,
    );
    let metadata = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Signature,
        "typescript.parameter_field_owner.signature",
        parameter,
    );
    assert_eq!(metadata.parent(), Some(method_decl.local_id()));
    let property = written_range(&text, "hidden: string");
    let (site, field) = definition(
        &fixture,
        &output,
        "hidden",
        EntityKind::Field,
        (property.0, property.0 + 6),
        property,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.parameter_field.property_identifier.definition"
    );
    owned(&fixture, &output, site, field, param_entity.id, property);
    let native_field = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        property,
    );
    assert_eq!(native_field.parent(), Some(method_decl.local_id()));
    let tree = control_tree(&text, false);
    let target = node(&tree, property, "property_signature");
    let object = target.parent().unwrap();
    assert_eq!(object.kind(), "object_type");
    let intersection = object.parent().unwrap();
    assert_eq!(intersection.kind(), "intersection_type");
    assert_eq!(intersection.parent().unwrap().kind(), "type_annotation");
    assert_eq!(
        intersection.parent().unwrap().parent().unwrap().parent(),
        node(&tree, full, "method_definition").child_by_field_name("parameters")
    );

    let healthy = "function healthy(options: { retained: boolean }) {}";
    for (wrong, recovered, opaque_count) in [
        (
            "function wrong(arg: (Base & { hidden: string })) {}",
            false,
            0,
        ),
        (
            "function wrong(arg: Base & ({ hidden: string })) {}",
            false,
            0,
        ),
        (
            "function wrong(arg: Base & Array<{ hidden: string }>) {}",
            false,
            1,
        ),
        (
            "function wrong(arg: Base & { hidden: string }[]) {}",
            false,
            1,
        ),
        (
            "function wrong(arg: Base & { hidden: string } | null) {}",
            false,
            1,
        ),
        (
            "function wrong(arg: Base & (Other | { hidden: string })) {}",
            false,
            0,
        ),
        (
            "function wrong<T>(arg: T extends string ? Base & { hidden: string } : Other) {}",
            false,
            1,
        ),
        (
            "const wrong = (arg: Base & { hidden: string }) => arg;",
            false,
            1,
        ),
        (
            "type Wrong = (arg: Base & { hidden: string }) => void;",
            false,
            1,
        ),
        (
            "class Wrong { method(arg: Base & ({ hidden: string })) {} }",
            false,
            0,
        ),
        (
            "function wrong(...arg: (Base & { hidden: string })[]) {}",
            false,
            0,
        ),
        (
            "function wrong(arg: Base & { hidden: string } = value) {}",
            false,
            0,
        ),
        (
            "function wrong({ arg }: Base & { hidden: string }) {}",
            false,
            0,
        ),
        (
            r"function wrong(a\u0072g: Base & { hidden: string }) {}",
            false,
            0,
        ),
        (
            "function wrong(arg: { hidden: string } & { hidden: number }) {}",
            false,
            0,
        ),
        (
            r"function wrong(arg: { hidden: string } & { h\u0069dden: number }) {}",
            false,
            0,
        ),
        (
            "function wrong(arg: Base & { hidden: string }, arg: number) {}",
            false,
            0,
        ),
        ("function wrong(arg: Base & { hidden: }) {}", true, 0),
    ] {
        let text = format!("{wrong}\n{healthy}\n");
        let tree = control_tree(&text, false);
        assert_eq!(tree.root_node().has_error(), recovered, "{wrong}");
        if !recovered {
            let property = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            assert_eq!(property.parent().unwrap().kind(), "object_type");
            if wrong == "class Wrong { method(arg: Base & ({ hidden: string })) {} }" {
                let wrapper = property.parent().unwrap().parent().unwrap();
                assert_eq!(wrapper.kind(), "parenthesized_type");
                assert_eq!(wrapper.parent().unwrap().kind(), "intersection_type");
            }
            assert_eq!(
                property.child_by_field_name("name").unwrap().kind(),
                "property_identifier"
            );
        }
        let selected = control_case("src/refused-parameter-intersection.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture,
            &parsed,
            &output,
            "hidden",
            opaque_count,
        );
        if recovered {
            assert!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.reason == SkippedRegionReason::ParseError)
            );
        }
        parameter_control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenParameterField {
                parameter: "options: { retained: boolean }",
                parameter_name: "options",
                callable: healthy,
                callable_kind: "function_declaration",
                name: "retained",
                property: "retained: boolean",
            },
            false,
        );
    }
    let text =
        "function duplicates(arg: { hidden: string; retained: boolean } & { hidden: number }) {}";
    let selected = control_case("src/duplicate-parameter-intersection.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "hidden")
    );
    parameter_control_field(
        &fixture,
        &parsed,
        &output,
        text,
        &WrittenParameterField {
            parameter: "arg: { hidden: string; retained: boolean } & { hidden: number }",
            parameter_name: "arg",
            callable: text,
            callable_kind: "function_declaration",
            name: "retained",
            property: "retained: boolean",
        },
        false,
    );
}

#[test]
fn parameter_intersections_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxKindLabel, testkit::MockParseProvider};
    refused_intersection_parameter_shapes();
    let owner = "function owner(arg: { inside: string } & Tail<string>) {}";
    let healthy = "function healthy(options: { retained: boolean }) {}";
    let text = format!("{owner}\n{healthy}\ninterface Existing {{ preserved: boolean }}\n");
    let selected = control_case("src/retained-parameter-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    let expected = WrittenParameterField {
        parameter: "arg: { inside: string } & Tail<string>",
        parameter_name: "arg",
        callable: owner,
        callable_kind: "function_declaration",
        name: "inside",
        property: "inside: string",
    };
    parameter_control_field(&fixture, &parsed, &output, &text, &expected, false);
    let parameter_name = scoped_range(&text, expected.parameter, "arg");
    let parameter = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.parameter.declaration",
        parameter_name,
    );
    let own_name = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Occurrence,
        "typescript.identifier.definition",
        parameter_name,
    );
    let metadata = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Signature,
        "typescript.parameter_field_owner.signature",
        written_range(&text, expected.parameter),
    );
    let native = provider();
    let budget = limits();
    for mode in [
        "missing-metadata",
        "ambiguous-metadata",
        "wrong-metadata-kind",
        "shifted-metadata",
        "wrong-metadata-parent",
        "missing-definition",
        "ambiguous-definition",
        "unavailable-name",
        "wrong-definition-label",
        "missing-parameter",
        "ambiguous-parameter",
        "wrong-owner-kind",
        "unmaterialized-owner",
    ] {
        let mut facts = parsed.facts().to_vec();
        let clone_fact = |original: &SyntaxFact, kind, range, parent, label| {
            SyntaxFact::new(
                original.local_id(),
                parent,
                kind,
                range,
                original.depth(),
                label,
            )
        };
        let next_id = facts
            .iter()
            .map(SyntaxFact::local_id)
            .max()
            .unwrap()
            .checked_add(1)
            .unwrap();
        match mode {
            "missing-metadata" => facts.retain(|fact| fact.local_id() != metadata.local_id()),
            "ambiguous-metadata" | "ambiguous-parameter" | "ambiguous-definition" => {
                let original = match mode {
                    "ambiguous-metadata" => metadata,
                    "ambiguous-parameter" => parameter,
                    _ => own_name,
                };
                facts.push(SyntaxFact::new(
                    next_id,
                    original.parent(),
                    original.kind(),
                    original.span(),
                    original.depth(),
                    original.syntax_kind().clone(),
                ));
            }
            "wrong-metadata-kind" | "shifted-metadata" | "wrong-metadata-parent" => {
                let root = facts
                    .iter()
                    .find(|fact| fact.kind() == SyntaxFactKind::Root)
                    .unwrap();
                let range = if mode == "shifted-metadata" {
                    SourceSpan::new(
                        metadata.span().file(),
                        metadata.span().start_byte() + 1,
                        metadata.span().end_byte(),
                    )
                    .unwrap()
                } else {
                    metadata.span()
                };
                let kind = if mode == "wrong-metadata-kind" {
                    SyntaxFactKind::Comment
                } else {
                    metadata.kind()
                };
                let parent = if mode == "wrong-metadata-parent" {
                    Some(root.local_id())
                } else {
                    metadata.parent()
                };
                let replacement = clone_fact(
                    metadata,
                    kind,
                    range,
                    parent,
                    metadata.syntax_kind().clone(),
                );
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == metadata.local_id())
                    .unwrap() = replacement;
            }
            "missing-definition" => facts.retain(|fact| fact.local_id() != own_name.local_id()),
            "missing-parameter" => facts.retain(|fact| {
                fact.local_id() != parameter.local_id() && fact.local_id() != own_name.local_id()
            }),
            "unavailable-name" => {
                let range = (parameter_name.1, parameter_name.1 + 3);
                assert_eq!(&text[range.0..range.1], ": {");
                let replacement = clone_fact(
                    own_name,
                    own_name.kind(),
                    span(&fixture, range),
                    own_name.parent(),
                    own_name.syntax_kind().clone(),
                );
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
                    .find(|fact| fact.local_id() == own_name.local_id())
                    .unwrap() = replacement;
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == parameter.local_id())
                    .unwrap() = clone_fact(
                    parameter,
                    parameter.kind(),
                    span(&fixture, range),
                    parameter.parent(),
                    parameter.syntax_kind().clone(),
                );
            }
            "wrong-definition-label" => {
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == own_name.local_id())
                    .unwrap() = clone_fact(
                    own_name,
                    own_name.kind(),
                    own_name.span(),
                    own_name.parent(),
                    SyntaxKindLabel::new("typescript.property_identifier.definition").unwrap(),
                );
            }
            "wrong-owner-kind" | "unmaterialized-owner" => {
                let label = if mode == "wrong-owner-kind" {
                    "typescript.variable.declaration"
                } else {
                    "typescript.unavailable.declaration"
                };
                let replacement = clone_fact(
                    parameter,
                    parameter.kind(),
                    parameter.span(),
                    parameter.parent(),
                    SyntaxKindLabel::new(label).unwrap(),
                );
                if mode == "unmaterialized-owner" {
                    assert!(rootlight_adapter_sdk::structural_entity_kind(&replacement).is_none());
                }
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == parameter.local_id())
                    .unwrap() = replacement;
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
        assert!(!refused.document().entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside"), "{mode}: no callable or outer owner can replace the missing Parameter proof");
        let inside = written_range(&text, "inside: string");
        assert!(
            refused
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.source.span() == span(&fixture, inside)),
            "{mode}: withheld child stays accounted"
        );
        if mode == "wrong-definition-label" {
            let (site, _) = definition(
                &fixture,
                &refused,
                "arg",
                EntityKind::Parameter,
                parameter_name,
                parameter_name,
            );
            assert_eq!(
                site.syntax_kind,
                "typescript.property_identifier.definition"
            );
        }
        let existing = written_range(&text, "interface Existing { preserved: boolean }");
        let existing_name = scoped_range(
            &text,
            "interface Existing { preserved: boolean }",
            "Existing",
        );
        let (_, interface) = definition(
            &fixture,
            &refused,
            "Existing",
            EntityKind::Interface,
            existing_name,
            existing,
        );
        let full = written_range(&text, "preserved: boolean");
        let (site, field) = definition(
            &fixture,
            &refused,
            "preserved",
            EntityKind::Field,
            (full.0, full.0 + 9),
            full,
        );
        owned(&fixture, &refused, site, field, interface.id, full);
        {
            parameter_control_field(
                &fixture,
                &parsed,
                &refused,
                &text,
                &WrittenParameterField {
                    parameter: "options: { retained: boolean }",
                    parameter_name: "options",
                    callable: healthy,
                    callable_kind: "function_declaration",
                    name: "retained",
                    property: "retained: boolean",
                },
                false,
            );
        }
    }
}

#[test]
fn parameter_intersections_rebind_encoded_sources_at_exact_quota() {
    let function = "function encoded(options: { readonly \u{3bb}?: string; other: number } & Tail<string>) { return options.other; }";
    let text = format!("// \u{394}\u{1f642}\r\n{function}\r\n");
    let expected = WrittenParameterField {
        parameter: "options: { readonly \u{3bb}?: string; other: number } & Tail<string>",
        parameter_name: "options",
        callable: function,
        callable_kind: "function_declaration",
        name: "\u{3bb}",
        property: "readonly \u{3bb}?: string",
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
        let selected = control_case("src/encoded-parameter-intersections.ts");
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
        let field = parameter_control_field(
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
            parameter_control_field(&next, &parsed, &replay, &text, &expected, little.is_some()),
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
