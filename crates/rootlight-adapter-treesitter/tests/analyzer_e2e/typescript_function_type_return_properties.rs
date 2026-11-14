//! Whole-original function type returns retain actual named TypeAlias owners.
//! All source geometry, Alias and generic parameter prerequisites precede Fields.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, OccurrenceRecord};
use std::{
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

struct Original {
    path: &'static str,
    bytes: &'static [u8],
    size: usize,
    crlf: usize,
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "src/v3/apiAsyncComponent.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_function_type_return_properties/src/v3/apiAsyncComponent.ts"
        ),
        size: 3085,
        crlf: 117,
    },
    Original {
        path: "src/v3/reactivity/ref.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_function_type_return_properties/src/v3/reactivity/ref.ts"
        ),
        size: 7242,
        crlf: 293,
    },
    Original {
        path: "types/options.d.ts",
        bytes: include_bytes!("../fixtures/typescript_union_type_properties/types/options.d.ts"),
        size: 9418,
        crlf: 349,
    },
];
struct Alias {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    value: (usize, usize),
    parameters: (usize, usize),
    body: (usize, usize),
    type_parameters: Option<(usize, usize)>,
}
const ALIASES: &[Alias] = &[
    Alias {
        name: "AsyncComponentFactory",
        name_span: (351, 372),
        full: (346, 482),
        value: (375, 482),
        parameters: (375, 377),
        body: (381, 482),
        type_parameters: None,
    },
    Alias {
        name: "CustomRefFactory",
        name_span: (3478, 3494),
        full: (3473, 3600),
        value: (3500, 3600),
        parameters: (3500, 3549),
        body: (3553, 3600),
        type_parameters: Some((3494, 3497)),
    },
    Alias {
        name: "AsyncComponentFactory",
        name_span: (2058, 2079),
        full: (2053, 2436),
        value: (2230, 2436),
        parameters: (2230, 2232),
        body: (2236, 2436),
        type_parameters: Some((2079, 2227)),
    },
];
struct Property {
    owner: usize,
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
}
const PROPERTIES: &[Property] = &[
    Property {
        owner: 0,
        name: "component",
        name_span: (386, 395),
        full: (386, 409),
        text: "component: Promise<any>",
    },
    Property {
        owner: 0,
        name: "loading",
        name_span: (413, 420),
        full: (413, 426),
        text: "loading?: any",
    },
    Property {
        owner: 0,
        name: "error",
        name_span: (430, 435),
        full: (430, 441),
        text: "error?: any",
    },
    Property {
        owner: 0,
        name: "delay",
        name_span: (445, 450),
        full: (445, 459),
        text: "delay?: number",
    },
    Property {
        owner: 0,
        name: "timeout",
        name_span: (463, 470),
        full: (463, 479),
        text: "timeout?: number",
    },
    Property {
        owner: 1,
        name: "get",
        name_span: (3558, 3561),
        full: (3558, 3570),
        text: "get: () => T",
    },
    Property {
        owner: 1,
        name: "set",
        name_span: (3574, 3577),
        full: (3574, 3597),
        text: "set: (value: T) => void",
    },
    Property {
        owner: 2,
        name: "component",
        name_span: (2241, 2250),
        full: (2241, 2335),
        text: "component: Promise<\r\n    ImportedComponent<Data, Methods, Computed, Props, SetupBindings>\r\n  >",
    },
    Property {
        owner: 2,
        name: "loading",
        name_span: (2339, 2346),
        full: (2339, 2366),
        text: "loading?: ImportedComponent",
    },
    Property {
        owner: 2,
        name: "error",
        name_span: (2370, 2375),
        full: (2370, 2395),
        text: "error?: ImportedComponent",
    },
    Property {
        owner: 2,
        name: "delay",
        name_span: (2399, 2404),
        full: (2399, 2413),
        text: "delay?: number",
    },
    Property {
        owner: 2,
        name: "timeout",
        name_span: (2417, 2424),
        full: (2417, 2433),
        text: "timeout?: number",
    },
];
struct Parameter {
    owner: usize,
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    uses: &'static [(usize, usize)],
}
const PARAMETERS: &[Parameter] = &[
    Parameter {
        owner: 1,
        name: "T",
        name_span: (3495, 3496),
        full: (3495, 3496),
        uses: &[(3569, 3570), (3587, 3588)],
    },
    Parameter {
        owner: 2,
        name: "Data",
        name_span: (2084, 2088),
        full: (2084, 2109),
        uses: &[(2284, 2288)],
    },
    Parameter {
        owner: 2,
        name: "Methods",
        name_span: (2114, 2121),
        full: (2114, 2145),
        uses: &[(2290, 2297)],
    },
    Parameter {
        owner: 2,
        name: "Computed",
        name_span: (2150, 2158),
        full: (2150, 2176),
        uses: &[(2299, 2307)],
    },
    Parameter {
        owner: 2,
        name: "Props",
        name_span: (2181, 2186),
        full: (2181, 2201),
        uses: &[(2309, 2314)],
    },
    Parameter {
        owner: 2,
        name: "SetupBindings",
        name_span: (2206, 2219),
        full: (2206, 2224),
        uses: &[(2316, 2329)],
    },
];
fn case(index: usize) -> LanguageCase {
    LanguageCase {
        path: ORIGINALS[index].path,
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

fn direct_tree(original: &Original) -> Tree {
    assert_eq!(original.bytes.len(), original.size);
    assert!(original.size < 64 * 1024);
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
        .expect("bounded independent parse of the whole original");
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, original.size));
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

fn geometry(index: usize, tree: &Tree) {
    let original = &ORIGINALS[index];
    let expected = &ALIASES[index];
    let alias = node(tree, expected.full, "type_alias_declaration");
    let name = node(tree, expected.name_span, "type_identifier");
    assert_eq!(alias.child_by_field_name("name"), Some(name));
    assert_eq!(&original.bytes[name.byte_range()], expected.name.as_bytes());
    let value = node(tree, expected.value, "function_type");
    assert_eq!(alias.child_by_field_name("value"), Some(value));
    let parameters = node(tree, expected.parameters, "formal_parameters");
    assert_eq!(value.child_by_field_name("parameters"), Some(parameters));
    let body = node(tree, expected.body, "object_type");
    assert_eq!(value.child_by_field_name("return_type"), Some(body));
    assert_eq!(body.parent(), Some(value));
    assert_eq!(value.parent(), Some(alias));
    if let Some(range) = expected.type_parameters {
        let generics = node(tree, range, "type_parameters");
        assert_eq!(alias.child_by_field_name("type_parameters"), Some(generics));
    } else {
        assert!(alias.child_by_field_name("type_parameters").is_none());
    }
    for expected in PROPERTIES.iter().filter(|p| p.owner == index) {
        let property = node(tree, expected.full, "property_signature");
        let name = node(tree, expected.name_span, "property_identifier");
        assert_eq!(property.parent(), Some(body));
        assert_eq!(property.child_by_field_name("name"), Some(name));
        assert_eq!(&original.bytes[name.byte_range()], expected.name.as_bytes());
        assert_eq!(
            &original.bytes[property.byte_range()],
            expected.text.as_bytes()
        );
    }
    for parameter in PARAMETERS.iter().filter(|p| p.owner == index) {
        let name = node(tree, parameter.name_span, "type_identifier");
        let full = name.parent().unwrap();
        assert_eq!(full.kind(), "type_parameter");
        assert_eq!((full.start_byte(), full.end_byte()), parameter.full);
        assert_eq!(full.child_by_field_name("name"), Some(name));
        assert_eq!(full.parent().unwrap().kind(), "type_parameters");
        assert_eq!(full.parent().unwrap().parent(), Some(alias));
        assert_eq!(
            &original.bytes[name.byte_range()],
            parameter.name.as_bytes()
        );
        for range in parameter.uses {
            let use_node = node(tree, *range, "type_identifier");
            assert_eq!(
                &original.bytes[use_node.byte_range()],
                parameter.name.as_bytes()
            );
            assert!(expected.body.0 <= range.0 && range.1 <= expected.body.1);
        }
    }
}

fn frame(index: usize, fixture: &Fixture) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case(index), &budget);
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    let output = execute_analysis(
        &analyzer(&native, case(index)),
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
    assert_eq!(
        fixture.source.content_hash(),
        content_hash(ORIGINALS[index].bytes)
    );
    assert_eq!(output.document().files.len(), 1);
    let file = &output.document().files[0];
    assert_eq!(file.path, ORIGINALS[index].path);
    assert_eq!(file.content_hash, fixture.source.content_hash());
    assert_eq!(file.evidence.source.as_ref(), Some(&fixture.source));
    (parsed, output)
}

fn module<'a>(
    fixture: &Fixture,
    parsed: &'a ParseOutput,
    output: &'a AnalysisOutput,
) -> (&'a SyntaxFact, &'a EntityRecord) {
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
    assert_eq!(
        modules[0].container,
        Some(ContainerRef::File(fixture.source.span().file()))
    );
    let facts = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Module && fact.span() == fixture.source.span()
        })
        .collect::<Vec<_>>();
    assert_eq!(facts.len(), 1, "one actual full-source native Module");
    let roots = parsed
        .facts()
        .iter()
        .filter(|fact| Some(fact.local_id()) == facts[0].parent())
        .collect::<Vec<_>>();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].kind(), SyntaxFactKind::Root);
    assert_eq!(roots[0].span(), fixture.source.span());
    assert_eq!(roots[0].parent(), None);
    (facts[0], modules[0])
}

#[test]
fn whole_original_function_types_keep_return_properties_under_aliases() {
    assert_eq!(
        ORIGINALS
            .iter()
            .map(|original| original.size)
            .sum::<usize>(),
        19_745
    );
    assert_eq!(ALIASES.len(), 3);
    assert_eq!(PARAMETERS.len(), 6);
    assert_eq!(PROPERTIES.len(), 12);
    for (index, original) in ORIGINALS.iter().enumerate() {
        let tree = direct_tree(original);
        geometry(index, &tree);
    }
    let mut frames = Vec::new();
    for (index, original) in ORIGINALS.iter().enumerate() {
        let fixture = Fixture::new(case(index), original.bytes);
        let (parsed, output) = frame(index, &fixture);
        frames.push((fixture, parsed, output));
    }
    let mut aliases = Vec::new();
    let mut lambda_ids = Vec::new();
    let mut generic_ids = BTreeSet::new();
    let mut uses = 0;
    for (index, (fixture, parsed, output)) in frames.iter().enumerate() {
        let expected = &ALIASES[index];
        let (native_module, materialized_module) = module(fixture, parsed, output);
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.type_alias.declaration",
            expected.full,
        );
        if expected.type_parameters.is_some() {
            let scope = native_fact(
                fixture,
                parsed,
                SyntaxFactKind::Scope,
                "typescript.type_alias.scope",
                expected.full,
            );
            assert_eq!(declaration.parent(), Some(scope.local_id()));
            assert_eq!(scope.parent(), Some(native_module.local_id()));
        } else {
            assert_eq!(declaration.parent(), Some(native_module.local_id()));
        }
        let lambda = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Scope,
            "typescript.lambda.scope",
            expected.value,
        );
        assert_eq!(lambda.parent(), Some(declaration.local_id()));
        assert!(expected.full.0 <= expected.value.0 && expected.value.1 <= expected.full.1);
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            "typescript.type_identifier.definition",
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
        let (site, alias) = definition(
            fixture,
            output,
            expected.name,
            EntityKind::TypeAlias,
            expected.name_span,
            expected.full,
        );
        assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
        owned(
            fixture,
            output,
            site,
            alias,
            materialized_module.id,
            expected.full,
        );
        aliases.push(alias.id);
        lambda_ids.push(lambda.local_id());
        for expected in PARAMETERS.iter().filter(|p| p.owner == index) {
            let declaration = native_fact(
                fixture,
                parsed,
                SyntaxFactKind::Declaration,
                "typescript.type_parameter.declaration",
                expected.full,
            );
            let native_name = native_fact(
                fixture,
                parsed,
                SyntaxFactKind::Occurrence,
                "typescript.type_identifier.definition",
                expected.name_span,
            );
            assert_eq!(native_name.parent(), Some(declaration.local_id()));
            let (site, parameter) = definition(
                fixture,
                output,
                expected.name,
                EntityKind::TypeParameter,
                expected.name_span,
                expected.full,
            );
            assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
            owned(fixture, output, site, parameter, alias.id, expected.full);
            assert!(generic_ids.insert(parameter.id));
            for range in expected.uses {
                let sites = output
                    .document()
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::TypeUse
                            && site.source.span() == span(fixture, *range)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1, "one actual generic binder use");
                let site = sites[0];
                source(&site.source, fixture, *range);
                source(site.evidence.source.as_ref().unwrap(), fixture, *range);
                assert_eq!(
                    site.syntactic_text_hash,
                    content_hash(expected.name.as_bytes())
                );
                assert_eq!(
                    site.syntax_kind,
                    "typescript.type_parameter.type_use.reference"
                );
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Candidates {
                        symbols: vec![parameter.id],
                        total_count: 1,
                        completeness: CoverageStatus::Complete,
                    }
                );
                assert_eq!(site.confidence.get(), 399);
                uses += 1;
            }
        }
    }
    assert_eq!(aliases.iter().copied().collect::<BTreeSet<_>>().len(), 3);
    assert_eq!(generic_ids.len(), 6);
    assert_eq!(uses, 7);

    // Every Alias and generic binder is established before the new Fields.
    let mut fields = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for expected in PROPERTIES {
        let (fixture, parsed, output) = &frames[expected.owner];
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
            aliases[expected.owner],
            expected.full,
        );
        assert!(
            fields.insert(field.id),
            "each Alias/name pair has a distinct Field"
        );
        assert!(
            definitions.insert(site.id),
            "each written property has a distinct Definition"
        );
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            expected.full,
        );
        assert_eq!(declaration.parent(), Some(lambda_ids[expected.owner]));
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
    }
    assert_eq!(fields.len(), 12);
    assert_eq!(definitions.len(), 12);
}

struct WrittenAliasReturnField<'a> {
    alias_name: &'a str,
    alias_text: &'a str,
    value: &'a str,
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

fn scoped_range(text: &str, owner: &str, fragment: &str) -> (usize, usize) {
    let full = written_range(text, owner);
    assert_eq!(
        owner.matches(fragment).count(),
        1,
        "unique fragment inside its exact written Alias"
    );
    let start = full.0 + owner.find(fragment).unwrap();
    (start, start + fragment.len())
}

fn control_field(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    expected: &WrittenAliasReturnField<'_>,
    utf16: bool,
) -> SymbolId {
    let full = written_range(text, expected.alias_text);
    let start = full.0 + expected.alias_text.find(expected.alias_name).unwrap();
    let (site, alias) = definition(
        fixture,
        output,
        expected.alias_name,
        EntityKind::TypeAlias,
        physical_range(text, (start, start + expected.alias_name.len()), utf16),
        physical_range(text, full, utf16),
    );
    assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
    let Some(ContainerRef::Entity(parent)) = alias.container else {
        panic!("actual named Alias container")
    };
    owned(
        fixture,
        output,
        site,
        alias,
        parent,
        physical_range(text, full, utf16),
    );
    let native = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.type_alias.declaration",
        physical_range(text, full, utf16),
    );
    let value = scoped_range(text, expected.alias_text, expected.value);
    let scope = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Scope,
        "typescript.lambda.scope",
        physical_range(text, value, utf16),
    );
    assert_eq!(scope.parent(), Some(native.local_id()));
    let property = scoped_range(text, expected.alias_text, expected.property_text);
    let start = property.0 + expected.property_text.find(expected.name).unwrap();
    let field_full = physical_range(text, property, utf16);
    let field_name = physical_range(text, (start, start + expected.name.len()), utf16);
    let (site, field) = definition(
        fixture,
        output,
        expected.name,
        EntityKind::Field,
        field_name,
        field_full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.type_alias.property_identifier.definition"
    );
    owned(fixture, output, site, field, alias.id, field_full);
    let declaration = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        field_full,
    );
    assert_eq!(declaration.parent(), Some(scope.local_id()));
    let name = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Occurrence,
        &site.syntax_kind,
        field_name,
    );
    assert_eq!(name.parent(), Some(declaration.local_id()));
    field.id
}

#[test]
fn function_type_returns_keep_actual_alias_owners_and_existing_bindings() {
    let first = "type First<T> = (seed: T) => { readonly same?: T; count: number }";
    let second = "type Second = () => { same: boolean }";
    let function = "function legitimate(value: string) { return value }";
    let text = format!("{first}\nexport {second}\n{function}\nlegitimate(\"ok\");\n");
    let expectations = [
        WrittenAliasReturnField {
            alias_name: "First",
            alias_text: first,
            value: "(seed: T) => { readonly same?: T; count: number }",
            name: "same",
            property_text: "readonly same?: T",
        },
        WrittenAliasReturnField {
            alias_name: "First",
            alias_text: first,
            value: "(seed: T) => { readonly same?: T; count: number }",
            name: "count",
            property_text: "count: number",
        },
        WrittenAliasReturnField {
            alias_name: "Second",
            alias_text: second,
            value: "() => { same: boolean }",
            name: "same",
            property_text: "same: boolean",
        },
    ];
    for path in [
        "src/alias-function-return.ts",
        "src/alias-function-return.tsx",
    ] {
        let tree = control_tree(&text, path.ends_with(".tsx"));
        assert!(!tree.root_node().has_error());
        let selected = control_case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let mut identities = BTreeSet::new();
        for expected in &expectations {
            let full = written_range(&text, expected.alias_text);
            let alias = node(&tree, full, "type_alias_declaration");
            let value = node(
                &tree,
                scoped_range(&text, expected.alias_text, expected.value),
                "function_type",
            );
            assert_eq!(alias.child_by_field_name("value"), Some(value));
            let property = node(
                &tree,
                scoped_range(&text, expected.alias_text, expected.property_text),
                "property_signature",
            );
            assert_eq!(
                property.parent().unwrap(),
                value.child_by_field_name("return_type").unwrap()
            );
            assert!(identities.insert(control_field(
                &fixture, &parsed, &output, &text, expected, false
            )));
        }
        assert_eq!(identities.len(), 3);
        let owner_full = written_range(&text, function);
        let owner_name = scoped_range(&text, function, "legitimate");
        let (_, owner) = definition(
            &fixture,
            &output,
            "legitimate",
            EntityKind::Function,
            owner_name,
            owner_full,
        );
        let parameter_name = scoped_range(&text, function, "value: string");
        let (site, parameter) = definition(
            &fixture,
            &output,
            "value",
            EntityKind::Parameter,
            (parameter_name.0, parameter_name.0 + 5),
            (parameter_name.0, parameter_name.0 + 5),
        );
        owned(
            &fixture,
            &output,
            site,
            parameter,
            owner.id,
            (parameter_name.0, parameter_name.0 + 5),
        );
        let call = written_range(&text, "legitimate(\"ok\")");
        let calls = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span() == span(&fixture, (call.0, call.0 + "legitimate".len()))
                    && site.syntactic_text_hash == content_hash(b"legitimate")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            calls.len(),
            1,
            "the legitimate written call remains observable"
        );
        let shifted = format!("// prefix shifts bytes\n{text}");
        let moved = Fixture::new(selected, shifted.as_bytes());
        let (moved_parse, moved_output) = control_frame(&moved, selected);
        let moved_ids = expectations
            .iter()
            .map(|expected| {
                control_field(
                    &moved,
                    &moved_parse,
                    &moved_output,
                    &shifted,
                    expected,
                    false,
                )
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            moved_ids, identities,
            "written offsets do not define Field identity"
        );
        let edited = text.replace("same: boolean", "same: string");
        let edited_expected = WrittenAliasReturnField {
            alias_name: "Second",
            alias_text: "type Second = () => { same: string }",
            value: "() => { same: string }",
            name: "same",
            property_text: "same: string",
        };
        let changed = Fixture::new(selected, edited.as_bytes());
        let (changed_parse, changed_output) = control_frame(&changed, selected);
        let old_id = control_field(&fixture, &parsed, &output, &text, &expectations[2], false);
        assert_eq!(
            control_field(
                &changed,
                &changed_parse,
                &changed_output,
                &edited,
                &edited_expected,
                false
            ),
            old_id
        );
    }
}

fn refused_alias_function_returns() {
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

    let healthy = "type Healthy = () => { retained: boolean }";
    for (refused, fragment, allow_error, opaque_members) in [
        (
            "type Wrong = (() => { hidden: string });",
            "hidden: string",
            false,
            0,
        ),
        (
            "type Wrong = <T>() => { hidden: string };",
            "hidden: string",
            false,
            0,
        ),
        (
            "type Wrong = () => ({ hidden: string });",
            "hidden: string",
            false,
            0,
        ),
        (
            "type Wrong = () => { hidden: string }[];",
            "hidden: string",
            false,
            1,
        ),
        (
            "type Wrong = () => Promise<{ hidden: string }>;",
            "hidden: string",
            false,
            1,
        ),
        (
            "type Wrong = () => { hidden: string } | number;",
            "hidden: string",
            false,
            1,
        ),
        (
            "type Wrong = (() => { hidden: string }) & Other;",
            "hidden: string",
            false,
            0,
        ),
        (
            "type Wrong = { nested: () => { hidden: string } };",
            "hidden: string",
            false,
            1,
        ),
        (
            "interface Wrong { nested: () => ({ hidden: string }) }",
            "hidden: string",
            false,
            0,
        ),
        (
            "const wrong = () => ({ hidden: 'value' });",
            "hidden: 'value'",
            false,
            0,
        ),
        (
            "type Wrong = () => { hidden: string; hidden: number };",
            "hidden: string",
            false,
            0,
        ),
        (
            r"type Wrong = () => { hidden: string; h\u0069dden: number };",
            "hidden: string",
            false,
            0,
        ),
        ("type Wrong = () => { hidden: };", "hidden:", true, 0),
    ] {
        let text = format!("{refused}\n{healthy}\n");
        let tree = control_tree(&text, false);
        if allow_error {
            assert!(tree.root_node().has_error());
        } else {
            assert!(!tree.root_node().has_error());
        }
        let exact = written_range(&text, fragment);
        let found = tree
            .root_node()
            .named_descendant_for_byte_range(exact.0, exact.1)
            .unwrap();
        assert!(found.start_byte() <= exact.0 && exact.1 <= found.end_byte());
        assert_eq!(&text[exact.0..exact.1], fragment);

        if refused == "interface Wrong { nested: () => ({ hidden: string }) }" {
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
        let selected = control_case("src/refused-alias-function-return.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture,
            &parsed,
            &output,
            "hidden",
            opaque_members,
        );
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenAliasReturnField {
                alias_name: "Healthy",
                alias_text: healthy,
                value: "() => { retained: boolean }",
                name: "retained",
                property_text: "retained: boolean",
            },
            false,
        );
    }
}

#[test]
fn function_type_returns_refuse_unproved_shapes_and_alias_owners() {
    use rootlight_adapter_sdk::{SyntaxKindLabel, testkit::MockParseProvider};
    refused_alias_function_returns();
    let owner = "type Owner = () => { inside: string }";
    let healthy = "type Healthy = () => { retained: boolean }";
    let text = format!("{owner}\n{healthy}\n");
    let selected = control_case("src/retained-alias-function-return-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    control_field(
        &fixture,
        &parsed,
        &output,
        &text,
        &WrittenAliasReturnField {
            alias_name: "Owner",
            alias_text: owner,
            value: "() => { inside: string }",
            name: "inside",
            property_text: "inside: string",
        },
        false,
    );
    let owner_name = scoped_range(&text, owner, "Owner");
    let original = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Occurrence,
        "typescript.type_identifier.definition",
        owner_name,
    );
    let native = provider();
    let budget = limits();
    for mode in [
        "missing",
        "conflicting",
        "duplicate",
        "moved-name",
        "unavailable",
        "wrong-label",
        "wrong-kind",
        "unmaterialized",
        "scope-label",
        "scope-parent",
    ] {
        let mut facts = parsed.facts().to_vec();
        let replace = |range, label| {
            SyntaxFact::new(
                original.local_id(),
                original.parent(),
                original.kind(),
                range,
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
                let inside = scoped_range(&text, owner, "inside: string");
                facts.push(SyntaxFact::new(
                    id,
                    original.parent(),
                    original.kind(),
                    span(&fixture, (inside.0, inside.0 + 6)),
                    original.depth(),
                    original.syntax_kind().clone(),
                ));
            }
            "duplicate" => {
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
                    original.span(),
                    original.depth(),
                    original.syntax_kind().clone(),
                ));
            }
            "moved-name" => {
                let inside = scoped_range(&text, owner, "inside: string");
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == original.local_id())
                    .unwrap() = replace(
                    span(&fixture, (inside.0, inside.0 + 6)),
                    original.syntax_kind().clone(),
                );
            }
            "unavailable" => {
                let start = written_range(&text, owner).0 + owner.find("= ()").unwrap();
                let range = (start, start + 3);
                assert_eq!(&text[range.0..range.1], "= (");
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
                let owner_fact = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == original.parent().unwrap())
                    .unwrap();
                let label = if mode == "wrong-kind" {
                    "typescript.variable.declaration"
                } else {
                    "typescript.unavailable.declaration"
                };
                *owner_fact = SyntaxFact::new(
                    owner_fact.local_id(),
                    owner_fact.parent(),
                    owner_fact.kind(),
                    owner_fact.span(),
                    owner_fact.depth(),
                    SyntaxKindLabel::new(label).unwrap(),
                );
                if mode == "unmaterialized" {
                    assert!(rootlight_adapter_sdk::structural_entity_kind(owner_fact).is_none());
                }
            }
            "scope-label" | "scope-parent" => {
                let module = facts
                    .iter()
                    .find(|fact| {
                        fact.kind() == SyntaxFactKind::Module
                            && fact.span() == fixture.source.span()
                    })
                    .unwrap()
                    .local_id();
                let range = span(
                    &fixture,
                    scoped_range(&text, owner, "() => { inside: string }"),
                );
                let scope = facts
                    .iter_mut()
                    .find(|fact| {
                        fact.kind() == SyntaxFactKind::Scope
                            && fact.span() == range
                            && fact.syntax_kind().as_str() == "typescript.lambda.scope"
                    })
                    .unwrap();
                let label = if mode == "scope-label" {
                    SyntaxKindLabel::new("typescript.unavailable.scope").unwrap()
                } else {
                    scope.syntax_kind().clone()
                };
                let parent = if mode == "scope-parent" {
                    Some(module)
                } else {
                    scope.parent()
                };
                *scope = SyntaxFact::new(
                    scope.local_id(),
                    parent,
                    scope.kind(),
                    scope.span(),
                    scope.depth(),
                    label,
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
        let refused = analyze(
            &frontend,
            &control_request(&fixture, selected, EncodingId::utf8(), &budget),
            &ExtensionSupport::default(),
        );
        validate_ir_document(
            refused.document(),
            budget.ir(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let inside = scoped_range(&text, owner, "inside: string");
        assert!(!refused.document().entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside"), "{mode}: no nearest owner donation");
        let moved_alias_definition = if mode == "moved-name" {
            let sites = refused
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source.span() == span(&fixture, (inside.0, inside.0 + 6))
                        && site.syntax_kind == "typescript.type_identifier.definition"
                })
                .collect::<Vec<_>>();
            assert_eq!(
                sites.len(),
                1,
                "the mock's moved Alias-own Definition remains observable"
            );
            let site = sites[0];
            source(&site.source, &fixture, (inside.0, inside.0 + 6));
            source(
                site.evidence.source.as_ref().unwrap(),
                &fixture,
                written_range(&text, owner),
            );
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("actual Alias-own Definition target")
            };
            let alias = refused
                .document()
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(alias.kind, EntityKind::TypeAlias);
            assert_eq!(alias.canonical_name, "inside");
            source(
                alias.evidence.source.as_ref().unwrap(),
                &fixture,
                written_range(&text, owner),
            );
            Some(site.id)
        } else {
            None
        };
        assert!(
            !refused.document().occurrences.iter().any(|site| site.role
                == OccurrenceRole::Definition
                && site.source.span() == span(&fixture, (inside.0, inside.0 + 6))
                && matches!(site.target, OccurrenceTarget::Resolved { .. })
                && Some(site.id) != moved_alias_definition),
            "{mode}"
        );
        assert!(
            refused
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.source.span() == span(&fixture, inside)),
            "{mode}: withheld child is accounted"
        );
        if mode == "unmaterialized" {
            assert!(!refused.document().entities.iter().any(|entity| {
                entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span() == span(&fixture, written_range(&text, owner)))
            }));
        }
        if mode == "wrong-label" {
            let (site, _) = definition(
                &fixture,
                &refused,
                "Owner",
                EntityKind::TypeAlias,
                owner_name,
                written_range(&text, owner),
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
            &WrittenAliasReturnField {
                alias_name: "Healthy",
                alias_text: healthy,
                value: "() => { retained: boolean }",
                name: "retained",
                property_text: "retained: boolean",
            },
            false,
        );
    }
}

#[test]
fn function_type_returns_rebind_encoded_sources_at_exact_quota() {
    let function = "type Encoded = (seed: string) => { readonly \u{3bb}?: string; other: number }";
    let text = format!("// \u{394}\u{1f642}\r\n{function}\r\n");
    let expected = WrittenAliasReturnField {
        alias_name: "Encoded",
        alias_text: function,
        value: "(seed: string) => { readonly \u{3bb}?: string; other: number }",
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
        let selected = control_case("src/encoded-alias-function-return-fields.ts");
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
