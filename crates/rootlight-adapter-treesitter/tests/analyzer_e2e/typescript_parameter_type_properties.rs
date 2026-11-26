//! Direct parameter annotations keep their actual named Parameter carriers.
//! All seven current carriers and existing facts precede the missing-member probe.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse, structural_entity_kind,
};
use rootlight_ir::{ContainerRef, EntityRecord, OccurrenceRecord};
use std::{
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
        path: "packages/compiler-sfc/src/stylePreprocessors.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_parameter_type_properties/packages/compiler-sfc/src/stylePreprocessors.ts"
        ),
        length: 3386,
        crlf: 135,
    },
    Original {
        path: "src/compiler/create-compiler.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_parameter_type_properties/src/compiler/create-compiler.ts"
        ),
        length: 2603,
        crlf: 83,
    },
    Original {
        path: "src/compiler/helpers.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_parameter_type_properties/src/compiler/helpers.ts"
        ),
        length: 6144,
        crlf: 243,
    },
    Original {
        path: "src/core/components/keep-alive.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_parameter_type_properties/src/core/components/keep-alive.ts"
        ),
        length: 4529,
        crlf: 171,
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
    object: (usize, usize),
    parameters: (usize, usize),
    callable: (usize, usize),
    callable_kind: &'static str,
    scope_label: &'static str,
}
const PARAMETERS: &[Parameter] = &[
    Parameter {
        file: 0,
        name: "options",
        name_span: (215, 222),
        full: (215, 354),
        native_kind: "required_parameter",
        annotation: (222, 354),
        object: (224, 354),
        parameters: (157, 357),
        callable: (157, 385),
        callable_kind: "function_type",
        scope_label: "typescript.lambda.scope",
    },
    Parameter {
        file: 1,
        name: "range",
        name_span: (675, 680),
        full: (675, 712),
        native_kind: "required_parameter",
        annotation: (680, 712),
        object: (682, 712),
        parameters: (634, 743),
        callable: (634, 799),
        callable_kind: "arrow_function",
        scope_label: "typescript.lambda.scope",
    },
    Parameter {
        file: 1,
        name: "range",
        name_span: (1060, 1065),
        full: (1060, 1097),
        native_kind: "required_parameter",
        annotation: (1065, 1097),
        object: (1067, 1097),
        parameters: (1002, 1136),
        callable: (1002, 1562),
        callable_kind: "arrow_function",
        scope_label: "typescript.lambda.scope",
    },
    Parameter {
        file: 2,
        name: "range",
        name_span: (5924, 5929),
        full: (5924, 5964),
        native_kind: "optional_parameter",
        annotation: (5930, 5964),
        object: (5932, 5964),
        parameters: (5912, 5965),
        callable: (5891, 6142),
        callable_kind: "function_declaration",
        scope_label: "typescript.function.scope",
    },
    Parameter {
        file: 3,
        name: "keepAliveInstance",
        name_span: (1042, 1059),
        full: (1042, 1151),
        native_kind: "required_parameter",
        annotation: (1059, 1151),
        object: (1061, 1151),
        parameters: (1037, 1175),
        callable: (1018, 1507),
        callable_kind: "function_declaration",
        scope_label: "typescript.function.scope",
    },
    Parameter {
        file: 4,
        name: "options",
        name_span: (4493, 4500),
        full: (4493, 4618),
        native_kind: "required_parameter",
        annotation: (4500, 4618),
        object: (4502, 4618),
        parameters: (4492, 4619),
        callable: (4385, 4643),
        callable_kind: "function_signature",
        scope_label: "typescript.function_signature.scope",
    },
    Parameter {
        file: 4,
        name: "options",
        name_span: (4863, 4870),
        full: (4863, 4989),
        native_kind: "required_parameter",
        annotation: (4870, 4989),
        object: (4872, 4989),
        parameters: (4862, 4990),
        callable: (4721, 5021),
        callable_kind: "function_signature",
        scope_label: "typescript.function_signature.scope",
    },
];
struct Property {
    parameter: usize,
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
}
const PROPERTIES: &[Property] = &[
    Property {
        parameter: 0,
        name: "additionalData",
        name_span: (255, 269),
        full: (255, 327),
        text: "additionalData?: string | ((source: string, filename: string) => string)",
    },
    Property {
        parameter: 0,
        name: "filename",
        name_span: (333, 341),
        full: (333, 349),
        text: "filename: string",
    },
    Property {
        parameter: 1,
        name: "start",
        name_span: (684, 689),
        full: (684, 697),
        text: "start: number",
    },
    Property {
        parameter: 1,
        name: "end",
        name_span: (699, 702),
        full: (699, 710),
        text: "end: number",
    },
    Property {
        parameter: 2,
        name: "start",
        name_span: (1069, 1074),
        full: (1069, 1082),
        text: "start: number",
    },
    Property {
        parameter: 2,
        name: "end",
        name_span: (1084, 1087),
        full: (1084, 1095),
        text: "end: number",
    },
    Property {
        parameter: 3,
        name: "start",
        name_span: (5934, 5939),
        full: (5934, 5948),
        text: "start?: number",
    },
    Property {
        parameter: 3,
        name: "end",
        name_span: (5950, 5953),
        full: (5950, 5962),
        text: "end?: number",
    },
    Property {
        parameter: 4,
        name: "cache",
        name_span: (1068, 1073),
        full: (1068, 1088),
        text: "cache: CacheEntryMap",
    },
    Property {
        parameter: 4,
        name: "keys",
        name_span: (1094, 1098),
        full: (1094, 1108),
        text: "keys: string[]",
    },
    Property {
        parameter: 4,
        name: "_vnode",
        name_span: (1114, 1120),
        full: (1114, 1127),
        text: "_vnode: VNode",
    },
    Property {
        parameter: 4,
        name: "$vnode",
        name_span: (1133, 1139),
        full: (1133, 1146),
        text: "$vnode: VNode",
    },
    Property {
        parameter: 5,
        name: "functional",
        name_span: (4507, 4517),
        full: (4507, 4523),
        text: "functional: true",
    },
    Property {
        parameter: 5,
        name: "props",
        name_span: (4527, 4532),
        full: (4527, 4546),
        text: "props?: PropNames[]",
    },
    Property {
        parameter: 5,
        name: "render",
        name_span: (4550, 4556),
        full: (4550, 4615),
        text: "render?: (h: CreateElement, context: RenderContext<Props>) => any",
    },
    Property {
        parameter: 6,
        name: "functional",
        name_span: (4877, 4887),
        full: (4877, 4893),
        text: "functional: true",
    },
    Property {
        parameter: 6,
        name: "props",
        name_span: (4897, 4902),
        full: (4897, 4917),
        text: "props?: PropsOptions",
    },
    Property {
        parameter: 6,
        name: "render",
        name_span: (4921, 4927),
        full: (4921, 4986),
        text: "render?: (h: CreateElement, context: RenderContext<Props>) => any",
    },
];
struct LegacyField {
    file: usize,
    owner_name: &'static str,
    owner_native: &'static str,
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
    label: &'static str,
}
const LEGACY_FIELDS: &[LegacyField] = &[
    LegacyField {
        file: 0,
        owner_name: "StylePreprocessorResults",
        owner_native: "interface_declaration",
        name: "code",
        name_span: (436, 440),
        full: (436, 448),
        text: "code: string",
        label: "typescript.property_identifier.definition",
    },
    LegacyField {
        file: 0,
        owner_name: "StylePreprocessorResults",
        owner_native: "interface_declaration",
        name: "map",
        name_span: (452, 455),
        full: (452, 464),
        text: "map?: object",
        label: "typescript.property_identifier.definition",
    },
    LegacyField {
        file: 0,
        owner_name: "StylePreprocessorResults",
        owner_native: "interface_declaration",
        name: "errors",
        name_span: (468, 474),
        full: (468, 483),
        text: "errors: Error[]",
        label: "typescript.property_identifier.definition",
    },
    LegacyField {
        file: 0,
        owner_name: "StylePreprocessorResults",
        owner_native: "interface_declaration",
        name: "dependencies",
        name_span: (487, 499),
        full: (487, 509),
        text: "dependencies: string[]",
        label: "typescript.property_identifier.definition",
    },
    LegacyField {
        file: 2,
        owner_name: "Range",
        owner_native: "type_alias_declaration",
        name: "start",
        name_span: (174, 179),
        full: (174, 188),
        text: "start?: number",
        label: "typescript.type_alias.property_identifier.definition",
    },
    LegacyField {
        file: 2,
        owner_name: "Range",
        owner_native: "type_alias_declaration",
        name: "end",
        name_span: (190, 193),
        full: (190, 202),
        text: "end?: number",
        label: "typescript.type_alias.property_identifier.definition",
    },
    LegacyField {
        file: 3,
        owner_name: "CacheEntry",
        owner_native: "type_alias_declaration",
        name: "name",
        name_span: (359, 363),
        full: (359, 372),
        text: "name?: string",
        label: "typescript.type_alias.property_identifier.definition",
    },
    LegacyField {
        file: 3,
        owner_name: "CacheEntry",
        owner_native: "type_alias_declaration",
        name: "tag",
        name_span: (376, 379),
        full: (376, 388),
        text: "tag?: string",
        label: "typescript.type_alias.property_identifier.definition",
    },
    LegacyField {
        file: 3,
        owner_name: "CacheEntry",
        owner_native: "type_alias_declaration",
        name: "componentInstance",
        name_span: (392, 409),
        full: (392, 421),
        text: "componentInstance?: Component",
        label: "typescript.type_alias.property_identifier.definition",
    },
    LegacyField {
        file: 4,
        owner_name: "DefineComponent",
        owner_native: "type_alias_declaration",
        name: "props",
        name_span: (1579, 1584),
        full: (1579, 1604),
        text: "props: PropsOrPropOptions",
        label: "typescript.type_alias.property_identifier.definition",
    },
];
struct Observable {
    file: usize,
    name: &'static str,
    name_span: (usize, usize),
    role: OccurrenceRole,
}
const OBSERVABLES: &[Observable] = &[
    Observable {
        file: 0,
        name: "getSource",
        name_span: (692, 701),
        role: OccurrenceRole::CallSite,
    },
    Observable {
        file: 2,
        name: "rangeSetItem",
        name_span: (774, 786),
        role: OccurrenceRole::CallSite,
    },
    Observable {
        file: 3,
        name: "pruneCacheEntry",
        name_span: (1393, 1408),
        role: OccurrenceRole::CallSite,
    },
    Observable {
        file: 1,
        name: "range",
        name_span: (1241, 1246),
        role: OccurrenceRole::Reference,
    },
    Observable {
        file: 2,
        name: "range",
        name_span: (5975, 5980),
        role: OccurrenceRole::Reference,
    },
    Observable {
        file: 3,
        name: "keepAliveInstance",
        name_span: (1221, 1238),
        role: OccurrenceRole::Reference,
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

fn geometry(trees: &[Tree]) {
    assert_eq!(
        ORIGINALS
            .iter()
            .map(|original| original.length)
            .sum::<usize>(),
        21_685
    );
    assert_eq!(PARAMETERS.len(), 7);
    assert_eq!(PROPERTIES.len(), 18);
    let mut required = 0_usize;
    let mut optional = 0_usize;
    for (index, expected) in PARAMETERS.iter().enumerate() {
        let tree = &trees[expected.file];
        let original = &ORIGINALS[expected.file];
        let parameter = node(tree, expected.full, expected.native_kind);
        let name = node(tree, expected.name_span, "identifier");
        let annotation = node(tree, expected.annotation, "type_annotation");
        let object = node(tree, expected.object, "object_type");
        let parameters = node(tree, expected.parameters, "formal_parameters");
        let callable = node(tree, expected.callable, expected.callable_kind);
        assert_eq!(parameter.child_by_field_name("pattern"), Some(name));
        assert_eq!(name.parent(), Some(parameter));
        assert_eq!(parameter.child_by_field_name("type"), Some(annotation));
        assert!(parameter.child_by_field_name("value").is_none());
        assert_eq!(annotation.parent(), Some(parameter));
        assert_eq!(annotation.named_child_count(), 1);
        assert_eq!(annotation.named_child(0), Some(object));
        assert_eq!(object.parent(), Some(annotation));
        assert_eq!(parameter.parent(), Some(parameters));
        assert_eq!(callable.child_by_field_name("parameters"), Some(parameters));
        assert_eq!(parameters.parent(), Some(callable));
        assert_eq!(&original.bytes[name.byte_range()], expected.name.as_bytes());
        assert_eq!(parameter.start_byte(), name.start_byte());
        assert_eq!(object.child(0).unwrap().kind(), "{");
        let last = u32::try_from(object.child_count().checked_sub(1).unwrap()).unwrap();
        assert_eq!(object.child(last).unwrap().kind(), "}");
        for property in PROPERTIES
            .iter()
            .filter(|property| property.parameter == index)
        {
            let written = node(tree, property.full, "property_signature");
            let name = node(tree, property.name_span, "property_identifier");
            assert_eq!(written.parent(), Some(object));
            assert_eq!(written.child_by_field_name("name"), Some(name));
            assert_eq!(&original.bytes[name.byte_range()], property.name.as_bytes());
            assert_eq!(
                &original.bytes[written.byte_range()],
                property.text.as_bytes()
            );
            match expected.native_kind {
                "required_parameter" => required += 1,
                "optional_parameter" => optional += 1,
                _ => panic!("only the selected simple parameter kinds"),
            }
        }
    }
    assert_eq!((required, optional), (16, 2));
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
    let signature_owner = semantic.kind == EntityKind::Namespace
        && semantic
            .flags
            .contains(&rootlight_ir::EntityFlag::Synthetic)
        && semantic.canonical_name.starts_with("scope@");
    let matching = chain
        .iter()
        .filter(|fact| {
            if fact.span() != evidence.span() {
                return false;
            }
            if !signature_owner {
                return structural_entity_kind(fact) == Some(semantic.kind);
            }
            let labels: &[&str] = match fact.syntax_kind().as_str() {
                "typescript.lambda.scope" => &[
                    "typescript.function_type_formals.scope_type",
                    "typescript.call_signature_formals.scope_type",
                    "typescript.construct_signature_formals.scope_type",
                ],
                "typescript.index_signature.scope" => {
                    &["typescript.index_signature_parameter.scope_type"]
                }
                _ => return false,
            };
            fact.kind() == SyntaxFactKind::Scope
                && parsed
                    .facts()
                    .iter()
                    .filter(|candidate| {
                        candidate.kind() == SyntaxFactKind::Signature
                            && labels.contains(&candidate.syntax_kind().as_str())
                            && candidate.span().start_byte() <= declaration.span().start_byte()
                            && candidate.span().end_byte() >= declaration.span().end_byte()
                            && ancestors(parsed, candidate)
                                .iter()
                                .any(|parent| parent.local_id() == fact.local_id())
                    })
                    .count()
                    == 1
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

#[test]
fn whole_original_parameters_keep_written_properties_under_actual_parameters() {
    let trees = ORIGINALS.iter().map(direct_tree).collect::<Vec<_>>();
    geometry(&trees);
    let frames = ORIGINALS.iter().map(frame).collect::<Vec<_>>();
    let mut parameters = Vec::new();
    let mut parameter_ids = BTreeSet::new();
    let mut parameter_definitions = BTreeSet::new();
    let mut callable_scopes = BTreeSet::new();
    for expected in PARAMETERS {
        let (fixture, parsed, output) = &frames[expected.file];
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
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            "typescript.identifier.definition",
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
        let scope = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Scope,
            expected.scope_label,
            expected.callable,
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
                .any(|fact| fact.kind() == SyntaxFactKind::Module
                    && fact.span() == fixture.source.span())
        );
        assert!(
            callable_scopes.insert((expected.file, scope.local_id())),
            "each selected Parameter has a distinct actual callable scope"
        );
        let (site, parameter) = definition(
            fixture,
            output,
            expected.name,
            EntityKind::Parameter,
            expected.name_span,
            expected.name_span,
        );
        assert_eq!(site.syntax_kind, "typescript.identifier.definition");
        let parent = actual_container(fixture, parsed, output, declaration, parameter);
        owned(fixture, output, site, parameter, parent, expected.name_span);
        assert!(
            parameter_ids.insert(parameter.id),
            "range/options in different actual scopes cannot coalesce"
        );
        assert!(parameter_definitions.insert(site.id));
        parameters.push(parameter.id);
    }
    assert_eq!(parameter_ids.len(), 7);
    assert_eq!(callable_scopes.len(), 7);

    let mut fields = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for expected in LEGACY_FIELDS {
        let (fixture, parsed, output) = &frames[expected.file];
        let original = &ORIGINALS[expected.file];
        let tree = &trees[expected.file];
        let property = node(tree, expected.full, "property_signature");
        assert_eq!(
            &original.bytes[property.byte_range()],
            expected.text.as_bytes()
        );
        let mut owner = property.parent().unwrap();
        while owner.kind() != expected.owner_native {
            owner = owner.parent().unwrap();
        }
        let owner_name = owner.child_by_field_name("name").unwrap();
        assert_eq!(
            &original.bytes[owner_name.byte_range()],
            expected.owner_name.as_bytes()
        );
        let owner_range = (owner.start_byte(), owner.end_byte());
        let owner_name_range = (owner_name.start_byte(), owner_name.end_byte());
        let kind = if expected.owner_native == "interface_declaration" {
            EntityKind::Interface
        } else {
            EntityKind::TypeAlias
        };
        let (_, owner_entity) = definition(
            fixture,
            output,
            expected.owner_name,
            kind,
            owner_name_range,
            owner_range,
        );
        let (site, field) = definition(
            fixture,
            output,
            expected.name,
            EntityKind::Field,
            expected.name_span,
            expected.full,
        );
        assert_eq!(site.syntax_kind, expected.label);
        owned(fixture, output, site, field, owner_entity.id, expected.full);
        assert!(fields.insert(field.id));
        assert!(definitions.insert(site.id));
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            expected.full,
        );
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            expected.label,
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
    }
    for expected in OBSERVABLES {
        let (fixture, parsed, output) = &frames[expected.file];
        let original = &ORIGINALS[expected.file];
        let identifier = node(&trees[expected.file], expected.name_span, "identifier");
        assert_eq!(
            &original.bytes[identifier.byte_range()],
            expected.name.as_bytes()
        );
        if expected.role == OccurrenceRole::CallSite {
            let call = identifier.parent().unwrap();
            assert_eq!(call.kind(), "call_expression");
            assert_eq!(call.child_by_field_name("function"), Some(identifier));
        }
        let sites = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == expected.role
                    && site.source.span() == span(fixture, expected.name_span)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            sites.len(),
            1,
            "existing written Parameter reference or call remains present"
        );
        let site = sites[0];
        source(&site.source, fixture, expected.name_span);
        assert_eq!(
            site.syntactic_text_hash,
            content_hash(expected.name.as_bytes())
        );
        native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            expected.name_span,
        );
    }

    // Every current Parameter and preservation prerequisite precedes the first missing Field.
    for expected in PROPERTIES {
        let owner = &PARAMETERS[expected.parameter];
        let (fixture, parsed, output) = &frames[owner.file];
        let (site, field) = definition(
            fixture,
            output,
            expected.name,
            EntityKind::Field,
            expected.name_span,
            expected.full,
        );
        owned(
            fixture,
            output,
            site,
            field,
            parameters[expected.parameter],
            expected.full,
        );
        assert!(
            fields.insert(field.id),
            "each actual Parameter/name has its own Field"
        );
        assert!(definitions.insert(site.id));
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            expected.full,
        );
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
        let parameter_declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.parameter.declaration",
            owner.name_span,
        );
        assert_ne!(
            declaration.parent(),
            Some(parameter_declaration.local_id()),
            "a NAME span cannot contain a property annotation"
        );
        let scope = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Scope,
            owner.scope_label,
            owner.callable,
        );
        let chain = ancestors(parsed, declaration);
        let nearest_scope = chain
            .iter()
            .find(|fact| fact.kind() == SyntaxFactKind::Scope)
            .unwrap();
        assert_eq!(nearest_scope.local_id(), scope.local_id());
    }
    assert_eq!(fields.len(), LEGACY_FIELDS.len() + 18);
    assert_eq!(definitions.len(), LEGACY_FIELDS.len() + 18);
}

use rootlight_ir::{FactRef, LexicalEvidenceKind};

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
            let signatures = output
                .document()
                .extensions
                .iter()
                .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
                .filter_map(|envelope| {
                    let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                    (lexical.kind() == LexicalEvidenceKind::Signature
                        && lexical.subject() == FactRef::Entity(function.id))
                    .then(|| (envelope, lexical.text().to_owned()))
                })
                .collect::<Vec<_>>();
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
fn parameter_annotation_fields_keep_actual_named_owners_and_bindings() {
    const TEXT: &str = "type Shape = (options: { readonly label?: string; other: number }) => void;\nconst first = (range: { start: number; end: number }) => range.start;\nconst second = (λ: { start: number; last: number }) => λ.start;\nfunction regular(range?: { start?: number; finish?: number }) { return range?.start; }\nfunction other(keep: { cache: number; keys: string[] }) { return keep.cache; }\ndeclare function signed(options: { enabled: true; render?: (value: string) => string }): void;\ndeclare function signed(options: { ready: true; value?: string }): number;\nregular();\nother({ cache: 1, keys: [] });\nsigned({ enabled: true });\n";
    let written = [
        WrittenParameterField {
            parameter: "options: { readonly label?: string; other: number }",
            parameter_name: "options",
            callable: "(options: { readonly label?: string; other: number }) => void",
            callable_kind: "function_type",
            name: "label",
            property: "readonly label?: string",
        },
        WrittenParameterField {
            parameter: "range: { start: number; end: number }",
            parameter_name: "range",
            callable: "(range: { start: number; end: number }) => range.start",
            callable_kind: "arrow_function",
            name: "start",
            property: "start: number",
        },
        WrittenParameterField {
            parameter: "λ: { start: number; last: number }",
            parameter_name: "λ",
            callable: "(λ: { start: number; last: number }) => λ.start",
            callable_kind: "arrow_function",
            name: "start",
            property: "start: number",
        },
        WrittenParameterField {
            parameter: "range?: { start?: number; finish?: number }",
            parameter_name: "range",
            callable: "function regular(range?: { start?: number; finish?: number }) { return range?.start; }",
            callable_kind: "function_declaration",
            name: "start",
            property: "start?: number",
        },
        WrittenParameterField {
            parameter: "keep: { cache: number; keys: string[] }",
            parameter_name: "keep",
            callable: "function other(keep: { cache: number; keys: string[] }) { return keep.cache; }",
            callable_kind: "function_declaration",
            name: "cache",
            property: "cache: number",
        },
        WrittenParameterField {
            parameter: "options: { enabled: true; render?: (value: string) => string }",
            parameter_name: "options",
            callable: "function signed(options: { enabled: true; render?: (value: string) => string }): void;",
            callable_kind: "function_signature",
            name: "enabled",
            property: "enabled: true",
        },
        WrittenParameterField {
            parameter: "options: { ready: true; value?: string }",
            parameter_name: "options",
            callable: "function signed(options: { ready: true; value?: string }): number;",
            callable_kind: "function_signature",
            name: "ready",
            property: "ready: true",
        },
    ];
    for (path, suffix) in [
        ("src/parameter-owners.ts", ""),
        ("src/parameter-owners.tsx", "const view = <span />;\n"),
    ] {
        let selected = control_case(path);
        let text = format!("{TEXT}{suffix}");
        let tree = control_tree(&text, path.ends_with("tsx"));
        assert!(!tree.root_node().has_error());
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let mut owners = BTreeSet::new();
        let mut fields = BTreeSet::new();
        let original = written
            .iter()
            .map(|expected| {
                let ids =
                    parameter_control_field(&fixture, &parsed, &output, &text, expected, false);
                assert!(owners.insert(ids.0));
                assert!(fields.insert(ids.1));
                ids
            })
            .collect::<Vec<_>>();
        assert_eq!((owners.len(), fields.len()), (7, 7));
        for call in [
            "regular()",
            "other({ cache: 1, keys: [] })",
            "signed({ enabled: true })",
        ] {
            let full = written_range(&text, call);
            let length = call.find('(').unwrap();
            assert_eq!(
                output
                    .document()
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::CallSite
                        && site.source.span() == span(&fixture, (full.0, full.0 + length)))
                    .count(),
                1
            );
        }
        let shifted_text = format!("// source offset changes without a binding change\n{text}");
        let shifted = Fixture::new(selected, shifted_text.as_bytes());
        let (parsed, output) = control_frame(&shifted, selected);
        let shifted_ids = written
            .iter()
            .map(|expected| {
                parameter_control_field(&shifted, &parsed, &output, &shifted_text, expected, false)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            shifted_ids, original,
            "source offsets do not identify Parameter members"
        );
    }
}

fn refused_parameter_shapes() {
    let supported = "function intersected(arg: Base & { hidden: string }) {}";
    let selected = control_case("src/supported-parameter-intersection.ts");
    let fixture = Fixture::new(selected, supported.as_bytes());
    let tree = control_tree(supported, false);
    assert!(!tree.root_node().has_error());
    let full = written_range(supported, "arg: Base & { hidden: string }");
    let parameter = node(&tree, full, "required_parameter");
    let annotation = parameter.child_by_field_name("type").unwrap();
    let value = annotation.named_child(0).unwrap();
    assert_eq!(value.kind(), "intersection_type");
    let property = node(
        &tree,
        written_range(supported, "hidden: string"),
        "property_signature",
    );
    assert_eq!(property.parent().unwrap().parent(), Some(value));
    let (parsed, output) = control_frame(&fixture, selected);
    parameter_control_field(
        &fixture,
        &parsed,
        &output,
        supported,
        &WrittenParameterField {
            parameter: "arg: Base & { hidden: string }",
            parameter_name: "arg",
            callable: supported,
            callable_kind: "function_declaration",
            name: "hidden",
            property: "hidden: string",
        },
        false,
    );

    let healthy = "function healthy(options: { retained: boolean }) {}";
    for (wrong, recovered, object_parent, opaque_count) in [
        (
            "function wrong(arg: { hidden: string }[]) {}",
            false,
            "array_type",
            1,
        ),
        (
            "function wrong(arg: Array<{ hidden: string }>) {}",
            false,
            "type_arguments",
            1,
        ),
        (
            "function wrong(arg: ({ hidden: string })) {}",
            false,
            "parenthesized_type",
            0,
        ),
        (
            "function wrong(arg: { hidden: string } | null) {}",
            false,
            "union_type",
            1,
        ),
        (
            "function wrong(arg: (Base & { hidden: string })) {}",
            false,
            "intersection_type",
            0,
        ),
        (
            "function wrong(arg: [{ hidden: string }]) {}",
            false,
            "tuple_type",
            1,
        ),
        (
            "function wrong(...arg: { hidden: string }[]) {}",
            false,
            "array_type",
            1,
        ),
        (
            "function wrong(arg: { hidden: string } = { hidden: '' }) {}",
            false,
            "type_annotation",
            0,
        ),
        (
            "function wrong({ arg }: { hidden: string }) {}",
            false,
            "type_annotation",
            0,
        ),
        (
            "class Wrong { constructor(public arg: { hidden: string }) {} }",
            false,
            "type_annotation",
            1,
        ),
        (
            "class Wrong { method(arg: { hidden: string }) {} }",
            false,
            "type_annotation",
            1,
        ),
        (
            "function wrong(arg: { deeper: { hidden: string } }) {}",
            false,
            "type_annotation",
            1,
        ),
        (
            "function wrong(arg: { hidden: string; hidden: number }) {}",
            false,
            "type_annotation",
            0,
        ),
        (
            "function wrong(arg: { hidden: string; h\\u0069dden: number }) {}",
            false,
            "type_annotation",
            0,
        ),
        (
            "function wrong(arg: { hidden: string }, arg: number) {}",
            false,
            "type_annotation",
            0,
        ),
        (
            "function wrong(arg: { hidden: string }, a\\u0072g: number) {}",
            false,
            "type_annotation",
            0,
        ),
        (
            "function wrong(arg: { hidden: ; }) {}",
            true,
            "type_annotation",
            0,
        ),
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
            let object = property.parent().unwrap();
            assert_eq!(object.kind(), "object_type");
            assert_eq!(object.parent().unwrap().kind(), object_parent, "{wrong}");
        }

        if wrong == "function wrong(arg: (Base & { hidden: string })) {}" {
            let property = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            let intersection = property.parent().unwrap().parent().unwrap();
            assert_eq!(intersection.kind(), "intersection_type");
            assert_eq!(intersection.parent().unwrap().kind(), "parenthesized_type");
        }
        let selected = control_case("src/refused-parameter-shape.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture,
            &parsed,
            &output,
            "hidden",
            opaque_count,
        );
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
}

#[test]
fn parameter_annotation_fields_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxKindLabel, testkit::MockParseProvider};
    refused_parameter_shapes();
    let owner = "function owner(arg: { inside: string }) {}";
    let healthy = "function healthy(options: { retained: boolean }) {}";
    let text = format!("{owner}\n{healthy}\ninterface Existing {{ preserved: boolean }}\n");
    let selected = control_case("src/retained-parameter-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    let expected = WrittenParameterField {
        parameter: "arg: { inside: string }",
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
        "clipped-module",
        "wrong-root-kind",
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
            "clipped-module" => {
                let root = facts
                    .iter()
                    .find(|fact| fact.kind() == SyntaxFactKind::Root)
                    .unwrap()
                    .local_id();
                let module = facts
                    .iter()
                    .find(|fact| fact.kind() == SyntaxFactKind::Module)
                    .unwrap()
                    .clone();
                let range = span(&fixture, (0, text.len() - 1));
                for fact in &mut facts {
                    if fact.local_id() == module.local_id() {
                        *fact = clone_fact(
                            &module,
                            module.kind(),
                            range,
                            module.parent(),
                            module.syntax_kind().clone(),
                        );
                    } else if fact.parent() == Some(module.local_id())
                        && fact.span().end_byte() > range.end_byte()
                    {
                        assert_eq!(
                            fact.kind(),
                            SyntaxFactKind::Signature,
                            "whole-source metadata remains a valid Root sibling"
                        );
                        *fact = clone_fact(
                            fact,
                            fact.kind(),
                            fact.span(),
                            Some(root),
                            fact.syntax_kind().clone(),
                        );
                    }
                }
            }
            "wrong-root-kind" => {
                let root = facts
                    .iter_mut()
                    .find(|fact| fact.kind() == SyntaxFactKind::Root)
                    .unwrap();
                *root = clone_fact(
                    root,
                    SyntaxFactKind::Signature,
                    root.span(),
                    root.parent(),
                    SyntaxKindLabel::new("typescript.parameter_field_owner.signature").unwrap(),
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
        if !matches!(mode, "clipped-module" | "wrong-root-kind") {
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
fn parameter_annotation_fields_rebind_encoded_sources_at_exact_quota() {
    let function = "function encoded(options: { readonly \u{3bb}?: string; other: number }) { return options.other; }";
    let text = format!("// \u{394}\u{1f642}\r\n{function}\r\n");
    let expected = WrittenParameterField {
        parameter: "options: { readonly \u{3bb}?: string; other: number }",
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
        let selected = control_case("src/encoded-parameter-fields.ts");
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
