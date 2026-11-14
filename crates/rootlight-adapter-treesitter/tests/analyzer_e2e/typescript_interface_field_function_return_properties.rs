//! Whole Interface callback annotations retain their actual outer Field owners.
//! Every Interface, Field, scope and import prerequisite precedes new inner Fields.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind, OccurrenceRecord};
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
    interface_name: &'static str,
    interface_name_span: (usize, usize),
    interface_full: (usize, usize),
    interface_body: (usize, usize),
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "src/types/global-api.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_interface_field_function_return_properties/src/types/global-api.ts"
        ),
        size: 1099,
        crlf: 37,
        interface_name: "GlobalAPI",
        interface_name_span: (122, 131),
        interface_full: (112, 1097),
        interface_body: (132, 1097),
    },
    Original {
        path: "types/test/v3/define-component-test.tsx",
        bytes: include_bytes!(
            "../fixtures/typescript_nested_interface_properties/types/test/v3/define-component-test.tsx"
        ),
        size: 31512,
        crlf: 1227,
        interface_name: "ExpectedProps",
        interface_name_span: (503, 516),
        interface_full: (493, 1334),
        interface_body: (517, 1334),
    },
];
struct OuterField {
    original: usize,
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
    annotation: (usize, usize),
    function_type: (usize, usize),
    parameters: (usize, usize),
    body: (usize, usize),
}
const OUTER_FIELDS: &[OuterField] = &[
    OuterField {
        original: 0,
        name: "compile",
        name_span: (654, 661),
        full: (654, 751),
        text: "compile: (template: string) => {\r\n    render: Function\r\n    staticRenderFns: Array<Function>\r\n  }",
        annotation: (661, 751),
        function_type: (663, 751),
        parameters: (663, 681),
        body: (685, 751),
    },
    OuterField {
        original: 1,
        name: "ff",
        name_span: (814, 816),
        full: (814, 859),
        text: "ff?: (a: number, b: string) => { a: boolean }",
        annotation: (817, 859),
        function_type: (819, 859),
        parameters: (819, 841),
        body: (845, 859),
    },
    OuterField {
        original: 1,
        name: "eee",
        name_span: (916, 919),
        full: (916, 940),
        text: "eee: () => { a: string }",
        annotation: (919, 940),
        function_type: (921, 940),
        parameters: (921, 923),
        body: (927, 940),
    },
    OuterField {
        original: 1,
        name: "fff",
        name_span: (946, 949),
        full: (946, 991),
        text: "fff: (a: number, b: string) => { a: boolean }",
        annotation: (949, 991),
        function_type: (951, 991),
        parameters: (951, 973),
        body: (977, 991),
    },
    OuterField {
        original: 1,
        name: "ffff",
        name_span: (1039, 1043),
        full: (1039, 1085),
        text: "ffff: (a: number, b: string) => { a: boolean }",
        annotation: (1043, 1085),
        function_type: (1045, 1085),
        parameters: (1045, 1067),
        body: (1071, 1085),
    },
];
struct Property {
    outer: usize,
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
}
const PROPERTIES: &[Property] = &[
    Property {
        outer: 0,
        name: "render",
        name_span: (692, 698),
        full: (692, 708),
        text: "render: Function",
    },
    Property {
        outer: 0,
        name: "staticRenderFns",
        name_span: (714, 729),
        full: (714, 746),
        text: "staticRenderFns: Array<Function>",
    },
    Property {
        outer: 1,
        name: "a",
        name_span: (847, 848),
        full: (847, 857),
        text: "a: boolean",
    },
    Property {
        outer: 2,
        name: "a",
        name_span: (929, 930),
        full: (929, 938),
        text: "a: string",
    },
    Property {
        outer: 3,
        name: "a",
        name_span: (979, 980),
        full: (979, 989),
        text: "a: boolean",
    },
    Property {
        outer: 4,
        name: "a",
        name_span: (1073, 1074),
        full: (1073, 1083),
        text: "a: boolean",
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
    let language = if original.path.ends_with(".tsx") {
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
            &mut |offset, _| &original.bytes[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .expect("bounded independent whole-original parse");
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
    let interface = node(tree, original.interface_full, "interface_declaration");
    let name = node(tree, original.interface_name_span, "type_identifier");
    assert_eq!(interface.child_by_field_name("name"), Some(name));
    assert_eq!(
        &original.bytes[name.byte_range()],
        original.interface_name.as_bytes()
    );
    let interface_body = node(tree, original.interface_body, "interface_body");
    assert_eq!(interface.child_by_field_name("body"), Some(interface_body));
    for (outer_index, expected) in OUTER_FIELDS
        .iter()
        .enumerate()
        .filter(|(_, outer)| outer.original == index)
    {
        let outer = node(tree, expected.full, "property_signature");
        let name = node(tree, expected.name_span, "property_identifier");
        assert_eq!(outer.parent(), Some(interface_body));
        assert_eq!(outer.child_by_field_name("name"), Some(name));
        assert_eq!(&original.bytes[name.byte_range()], expected.name.as_bytes());
        assert_eq!(
            &original.bytes[outer.byte_range()],
            expected.text.as_bytes()
        );
        let annotation = node(tree, expected.annotation, "type_annotation");
        assert_eq!(outer.child_by_field_name("type"), Some(annotation));
        let function = node(tree, expected.function_type, "function_type");
        assert_eq!(function.parent(), Some(annotation));
        let parameters = node(tree, expected.parameters, "formal_parameters");
        assert_eq!(function.child_by_field_name("parameters"), Some(parameters));
        let body = node(tree, expected.body, "object_type");
        assert_eq!(function.child_by_field_name("return_type"), Some(body));
        assert_eq!(body.parent(), Some(function));
        for property in PROPERTIES
            .iter()
            .filter(|property| property.outer == outer_index)
        {
            let full = node(tree, property.full, "property_signature");
            let name = node(tree, property.name_span, "property_identifier");
            assert_eq!(full.parent(), Some(body));
            assert_eq!(full.child_by_field_name("name"), Some(name));
            assert_eq!(&original.bytes[name.byte_range()], property.name.as_bytes());
            assert_eq!(&original.bytes[full.byte_range()], property.text.as_bytes());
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

fn rooted_native(fixture: &Fixture, parsed: &ParseOutput, start: &SyntaxFact) -> BTreeSet<u64> {
    let mut seen = BTreeSet::new();
    let mut current = start;
    let mut module = false;
    loop {
        assert!(
            seen.insert(current.local_id()),
            "native parent ancestry is acyclic"
        );
        assert!(seen.len() <= parsed.facts().len());
        if current.kind() == SyntaxFactKind::Module {
            assert_eq!(current.span(), fixture.source.span());
            module = true;
        }
        let Some(parent_id) = current.parent() else {
            break;
        };
        let parents = parsed
            .facts()
            .iter()
            .filter(|fact| fact.local_id() == parent_id)
            .collect::<Vec<_>>();
        assert_eq!(parents.len(), 1);
        let parent = parents[0];
        assert_eq!(parent.span().file(), current.span().file());
        assert!(
            parent.span().start_byte() <= current.span().start_byte()
                && current.span().end_byte() <= parent.span().end_byte()
        );
        current = parent;
    }
    assert!(
        module,
        "actual native ancestry contains the whole-source Module"
    );
    assert_eq!(current.kind(), SyntaxFactKind::Root);
    assert_eq!(current.span(), fixture.source.span());
    seen
}

fn rooted_entity(fixture: &Fixture, output: &AnalysisOutput, entity: &EntityRecord) {
    let mut seen = BTreeSet::new();
    let mut current = entity;
    loop {
        assert!(seen.insert(current.id), "semantic ancestry is acyclic");
        assert!(seen.len() <= output.document().entities.len());
        match current.container {
            Some(ContainerRef::Entity(parent)) => {
                let parents = output
                    .document()
                    .entities
                    .iter()
                    .filter(|record| record.id == parent)
                    .collect::<Vec<_>>();
                assert_eq!(parents.len(), 1);
                let parent = parents[0];
                let outer = parent.evidence.source.as_ref().unwrap().span();
                let inner = current.evidence.source.as_ref().unwrap().span();
                assert!(
                    outer.start_byte() <= inner.start_byte()
                        && inner.end_byte() <= outer.end_byte()
                );
                current = parent;
            }
            Some(ContainerRef::File(file)) => {
                assert_eq!(file, fixture.source.span().file());
                assert_eq!(current.kind, EntityKind::Module);
                assert_eq!(current.evidence.source.as_ref(), Some(&fixture.source));
                break;
            }
            _ => panic!("actual semantic ancestry is rooted in its source Module"),
        }
    }
}

fn imports(tree: &Tree, fixture: &Fixture, parsed: &ParseOutput, output: &AnalysisOutput) {
    let mut cursor = tree.root_node().walk();
    let statements = tree
        .root_node()
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "import_statement")
        .collect::<Vec<_>>();
    assert!(
        !statements.is_empty(),
        "whole originals retain their written imports"
    );
    for statement in statements {
        let range = (statement.start_byte(), statement.end_byte());
        let source_node = statement.child_by_field_name("source").unwrap();
        assert_eq!(source_node.kind(), "string");
        let source_range = (source_node.start_byte(), source_node.end_byte());
        native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Signature,
            "typescript.import_source.signature",
            source_range,
        );
        let facts = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Import
                    && range.0 as u64 <= fact.span().start_byte()
                    && fact.span().end_byte() <= range.1 as u64
            })
            .collect::<Vec<_>>();
        assert_eq!(
            facts.len(),
            1,
            "one actual native import for each written statement"
        );
        let fact = facts[0];
        let sites = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::ImportUse
                    && site.source.span() == fact.span()
                    && site.syntax_kind == fact.syntax_kind().as_str()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            sites.len(),
            1,
            "the actual ImportUse remains observable without resolving absent modules"
        );
        let selected = (
            usize::try_from(fact.span().start_byte()).unwrap(),
            usize::try_from(fact.span().end_byte()).unwrap(),
        );
        source(&sites[0].source, fixture, selected);
        source(
            sites[0].evidence.source.as_ref().unwrap(),
            fixture,
            selected,
        );
    }
}

fn no_field_callable_signature(output: &AnalysisOutput, fields: &BTreeSet<SymbolId>) {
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
                && let FactRef::Entity(subject) = evidence.subject()
            {
                assert!(
                    !fields.contains(&subject),
                    "type formals must not donate a callable Signature to the outer Field"
                );
            }
        }
    }
}

#[test]
fn whole_original_interface_function_fields_keep_return_properties_under_fields() {
    assert_eq!(
        ORIGINALS
            .iter()
            .map(|original| original.size)
            .sum::<usize>(),
        32611
    );
    assert_eq!(OUTER_FIELDS.len(), 5);
    assert_eq!(PROPERTIES.len(), 6);
    let mut frames = Vec::new();
    for (index, original) in ORIGINALS.iter().enumerate() {
        let tree = direct_tree(original);
        geometry(index, &tree);
        let fixture = Fixture::new(case(index), original.bytes);
        let (parsed, output) = frame(index, &fixture);
        imports(&tree, &fixture, &parsed, &output);
        frames.push((fixture, parsed, output));
    }
    let mut interfaces = Vec::new();
    let mut native_interfaces = Vec::new();
    for (index, (fixture, parsed, output)) in frames.iter().enumerate() {
        let expected = &ORIGINALS[index];
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.interface.declaration",
            expected.interface_full,
        );
        rooted_native(fixture, parsed, declaration);
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            "typescript.type_identifier.definition",
            expected.interface_name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
        let (site, interface) = definition(
            fixture,
            output,
            expected.interface_name,
            EntityKind::Interface,
            expected.interface_name_span,
            expected.interface_full,
        );
        assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
        let Some(ContainerRef::Entity(parent)) = interface.container else {
            panic!("actual Interface container");
        };
        owned(
            fixture,
            output,
            site,
            interface,
            parent,
            expected.interface_full,
        );
        rooted_entity(fixture, output, interface);
        interfaces.push(interface.id);
        native_interfaces.push(declaration.local_id());
    }
    let mut outer_ids = Vec::new();
    let mut scopes = Vec::new();
    let mut all_outer_ids = BTreeSet::new();
    let mut all_scope_ids = BTreeSet::new();
    for expected in OUTER_FIELDS {
        let (fixture, parsed, output) = &frames[expected.original];
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            expected.full,
        );
        assert_eq!(
            declaration.parent(),
            Some(native_interfaces[expected.original])
        );
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            "typescript.property_identifier.definition",
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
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
            "typescript.property_identifier.definition"
        );
        owned(
            fixture,
            output,
            site,
            field,
            interfaces[expected.original],
            expected.full,
        );
        let scope = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Scope,
            "typescript.lambda.scope",
            expected.function_type,
        );
        assert_eq!(scope.parent(), Some(declaration.local_id()));
        let ancestry = rooted_native(fixture, parsed, scope);
        assert!(
            ancestry.contains(&declaration.local_id())
                && ancestry.contains(&native_interfaces[expected.original])
        );
        assert!(all_outer_ids.insert(field.id));
        assert!(all_scope_ids.insert((expected.original, scope.local_id())));
        outer_ids.push(field.id);
        scopes.push(scope.local_id());
    }
    assert_eq!(interfaces.iter().copied().collect::<BTreeSet<_>>().len(), 2);
    assert_eq!(all_outer_ids.len(), 5);
    assert_eq!(all_scope_ids.len(), 5);
    for (_, _, output) in &frames {
        no_field_callable_signature(output, &all_outer_ids);
    }

    // Both Interfaces and all five actual Field owners precede the missing return Fields.
    let mut fields = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for expected in PROPERTIES {
        let outer = &OUTER_FIELDS[expected.outer];
        let (fixture, parsed, output) = &frames[outer.original];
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
            outer_ids[expected.outer],
            expected.full,
        );
        assert!(
            fields.insert(field.id),
            "same returned name under distinct outer Fields stays distinct"
        );
        assert!(definitions.insert(site.id));
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            expected.full,
        );
        assert_eq!(declaration.parent(), Some(scopes[expected.outer]));
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
    }
    assert_eq!(fields.len(), 6);
    assert_eq!(definitions.len(), 6);
}

#[derive(Clone, Copy)]
struct WrittenInterfaceReturnField<'a> {
    interface_name: &'a str,
    interface_text: &'a str,
    outer_name: &'a str,
    outer_text: &'a str,
    function_type: &'a str,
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
        "unique fragment inside its exact written owner"
    );
    let start = full.0 + owner.find(fragment).unwrap();
    (start, start + fragment.len())
}

fn control_field(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    expected: &WrittenInterfaceReturnField<'_>,
    utf16: bool,
) -> SymbolId {
    let map = |range| physical_range(text, range, utf16);
    let full = written_range(text, expected.interface_text);
    let name = scoped_range(text, expected.interface_text, expected.interface_name);
    let (site, interface) = definition(
        fixture,
        output,
        expected.interface_name,
        EntityKind::Interface,
        map(name),
        map(full),
    );
    assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
    let Some(ContainerRef::Entity(parent)) = interface.container else {
        panic!("actual Interface semantic container")
    };
    owned(fixture, output, site, interface, parent, map(full));
    rooted_entity(fixture, output, interface);
    let native_interface = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.interface.declaration",
        map(full),
    );
    rooted_native(fixture, parsed, native_interface);
    let outer_full = scoped_range(text, expected.interface_text, expected.outer_text);
    let outer_name = scoped_range(text, expected.outer_text, expected.outer_name);
    let (site, outer) = definition(
        fixture,
        output,
        expected.outer_name,
        EntityKind::Field,
        map(outer_name),
        map(outer_full),
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    owned(fixture, output, site, outer, interface.id, map(outer_full));
    let outer_native = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        map(outer_full),
    );
    assert_eq!(outer_native.parent(), Some(native_interface.local_id()));
    let lambda = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Scope,
        "typescript.lambda.scope",
        map(scoped_range(
            text,
            expected.outer_text,
            expected.function_type,
        )),
    );
    assert_eq!(lambda.parent(), Some(outer_native.local_id()));
    rooted_native(fixture, parsed, lambda);
    let full = scoped_range(text, expected.outer_text, expected.property_text);
    let name = scoped_range(text, expected.property_text, expected.name);
    let (site, field) = definition(
        fixture,
        output,
        expected.name,
        EntityKind::Field,
        map(name),
        map(full),
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.interface_field.property_identifier.definition"
    );
    owned(fixture, output, site, field, outer.id, map(full));
    let native = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        map(full),
    );
    assert_eq!(native.parent(), Some(lambda.local_id()));
    let name = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Occurrence,
        &site.syntax_kind,
        map(name),
    );
    assert_eq!(name.parent(), Some(native.local_id()));
    no_field_callable_signature(output, &BTreeSet::from([outer.id, field.id]));
    field.id
}

#[test]
fn interface_function_return_fields_keep_actual_field_owners_and_bindings() {
    let first = "interface First<T> { readonly callback?: (seed: T) => { readonly same?: T; count: number } }";
    let second = "interface Second { callback: () => { same: boolean } }";
    let local = "interface Local { callback: () => { local: string } }";
    let function = "function legitimate(value: string) { return value }";
    let text = format!(
        "export {first}\n{second}\ndescribe('scope', () => {{ {local} }});\n{function}\nlegitimate(\"ok\");\n"
    );
    let expected = [
        WrittenInterfaceReturnField {
            interface_name: "First",
            interface_text: first,
            outer_name: "callback",
            outer_text: "readonly callback?: (seed: T) => { readonly same?: T; count: number }",
            function_type: "(seed: T) => { readonly same?: T; count: number }",
            name: "same",
            property_text: "readonly same?: T",
        },
        WrittenInterfaceReturnField {
            interface_name: "First",
            interface_text: first,
            outer_name: "callback",
            outer_text: "readonly callback?: (seed: T) => { readonly same?: T; count: number }",
            function_type: "(seed: T) => { readonly same?: T; count: number }",
            name: "count",
            property_text: "count: number",
        },
        WrittenInterfaceReturnField {
            interface_name: "Second",
            interface_text: second,
            outer_name: "callback",
            outer_text: "callback: () => { same: boolean }",
            function_type: "() => { same: boolean }",
            name: "same",
            property_text: "same: boolean",
        },
        WrittenInterfaceReturnField {
            interface_name: "Local",
            interface_text: local,
            outer_name: "callback",
            outer_text: "callback: () => { local: string }",
            function_type: "() => { local: string }",
            name: "local",
            property_text: "local: string",
        },
    ];
    for path in [
        "src/interface-return-fields.ts",
        "src/interface-return-fields.tsx",
    ] {
        let tree = control_tree(&text, path.ends_with(".tsx"));
        assert!(!tree.root_node().has_error());
        let selected = control_case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let mut identities = BTreeSet::new();
        for field in &expected {
            let outer = node(
                &tree,
                scoped_range(&text, field.interface_text, field.outer_text),
                "property_signature",
            );
            let function_type = node(
                &tree,
                scoped_range(&text, field.outer_text, field.function_type),
                "function_type",
            );
            assert_eq!(function_type.parent(), outer.child_by_field_name("type"));
            let inner = node(
                &tree,
                scoped_range(&text, field.outer_text, field.property_text),
                "property_signature",
            );
            assert_eq!(
                inner.parent(),
                function_type.child_by_field_name("return_type")
            );
            assert!(
                function_type
                    .child_by_field_name("type_parameters")
                    .is_none()
            );
            assert!(identities.insert(control_field(
                &fixture, &parsed, &output, &text, field, false
            )));
        }
        assert_eq!(identities.len(), 4);
        let owner_full = written_range(&text, function);
        let (_, owner) = definition(
            &fixture,
            &output,
            "legitimate",
            EntityKind::Function,
            scoped_range(&text, function, "legitimate"),
            owner_full,
        );
        let parameter_full = scoped_range(&text, function, "value: string");
        let name = (parameter_full.0, parameter_full.0 + "value".len());
        let (site, parameter) = definition(
            &fixture,
            &output,
            "value",
            EntityKind::Parameter,
            name,
            name,
        );
        owned(&fixture, &output, site, parameter, owner.id, name);
        let call = written_range(&text, "legitimate(\"ok\")");
        assert_eq!(
            output
                .document()
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::CallSite
                    && site.source.span() == span(&fixture, (call.0, call.0 + "legitimate".len()))
                    && site.syntactic_text_hash == content_hash(b"legitimate"))
                .count(),
            1
        );
        let shifted = format!("// prefix shifts bytes\n{text}");
        let moved = Fixture::new(selected, shifted.as_bytes());
        let (moved_parse, moved_output) = control_frame(&moved, selected);
        assert_eq!(
            expected
                .iter()
                .map(|field| control_field(
                    &moved,
                    &moved_parse,
                    &moved_output,
                    &shifted,
                    field,
                    false
                ))
                .collect::<BTreeSet<_>>(),
            identities
        );
        let edited = text.replace("same: boolean", "same: string");
        let changed = Fixture::new(selected, edited.as_bytes());
        let (changed_parse, changed_output) = control_frame(&changed, selected);
        let changed_expected = WrittenInterfaceReturnField {
            interface_text: "interface Second { callback: () => { same: string } }",
            outer_text: "callback: () => { same: string }",
            function_type: "() => { same: string }",
            property_text: "same: string",
            ..expected[2]
        };
        assert_eq!(
            control_field(
                &changed,
                &changed_parse,
                &changed_output,
                &edited,
                &changed_expected,
                false
            ),
            control_field(&fixture, &parsed, &output, &text, &expected[2], false)
        );
    }
}

fn refused_interface_function_returns() {
    let healthy = "interface Healthy { callback: () => { retained: boolean } }";
    for (refused, recovery, opaque_members) in [
        (
            "interface Wrong { box: () => ({ hidden: string }) }",
            false,
            0,
        ),
        (
            "interface Wrong { box: () => { hidden: string }[] }",
            false,
            1,
        ),
        (
            "interface Wrong { box: () => Promise<{ hidden: string }> }",
            false,
            1,
        ),
        (
            "interface Wrong { box: () => { hidden: string } | null }",
            false,
            1,
        ),
        (
            "interface Wrong { box: () => { hidden: string } & Other }",
            false,
            1,
        ),
        (
            "interface Wrong { box: (() => { hidden: string }) }",
            false,
            0,
        ),
        (
            "interface Wrong { box: <T>() => { hidden: string } }",
            false,
            0,
        ),
        ("class Wrong { box!: () => { hidden: string } }", false, 1),
        ("type Wrong = { box: () => { hidden: string } };", false, 1),
        (
            "declare const wrong: { box: () => { hidden: string } };",
            false,
            1,
        ),
        (
            "interface Wrong { box: () => { hidden: string; hidden: number } }",
            false,
            0,
        ),
        (
            r"interface Wrong { box: () => { hidden: string; h\u0069dden: number } }",
            false,
            0,
        ),
        (
            "interface Wrong { box: () => { hidden: string }; box: () => { other: number } }",
            false,
            0,
        ),
        (
            r"interface Wrong { box: () => { hidden: string }; b\u006fx: () => { other: number } }",
            false,
            0,
        ),
        ("interface Wrong { box: () => { hidden: } }", true, 0),
    ] {
        let text = format!("{refused}\n{healthy}\n");
        let tree = control_tree(&text, false);
        assert_eq!(tree.root_node().has_error(), recovery, "{refused}");
        if !recovery {
            let inner = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            assert_eq!(
                inner.child_by_field_name("name").unwrap().kind(),
                "property_identifier"
            );
            assert_eq!(inner.parent().unwrap().kind(), "object_type");
            if refused.contains("<T>()") {
                assert!(
                    inner
                        .parent()
                        .unwrap()
                        .parent()
                        .unwrap()
                        .child_by_field_name("type_parameters")
                        .is_some()
                );
            }
        }
        let selected = control_case("src/refused-interface-return-fields.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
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
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenInterfaceReturnField {
                interface_name: "Healthy",
                interface_text: healthy,
                outer_name: "callback",
                outer_text: "callback: () => { retained: boolean }",
                function_type: "() => { retained: boolean }",
                name: "retained",
                property_text: "retained: boolean",
            },
            false,
        );
    }
}

#[test]
fn interface_function_return_fields_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxKindLabel, testkit::MockParseProvider};
    refused_interface_function_returns();
    let owner = "interface Owner { box: () => { inside: string } }";
    let healthy = "interface Healthy { callback: () => { retained: boolean } }";
    let text = format!("{owner}\n{healthy}\n");
    let selected = control_case("src/retained-interface-return-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    control_field(
        &fixture,
        &parsed,
        &output,
        &text,
        &WrittenInterfaceReturnField {
            interface_name: "Owner",
            interface_text: owner,
            outer_name: "box",
            outer_text: "box: () => { inside: string }",
            function_type: "() => { inside: string }",
            name: "inside",
            property_text: "inside: string",
        },
        false,
    );
    let outer_full = scoped_range(&text, owner, "box: () => { inside: string }");
    let owner_name = scoped_range(&text, "box: () => { inside: string }", "box");
    let original = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Occurrence,
        "typescript.property_identifier.definition",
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
        "interface-name",
        "interface-kind",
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
            "conflicting" | "duplicate" => {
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
                    if mode == "duplicate" {
                        original.span()
                    } else {
                        span(&fixture, (inside.0, inside.0 + 6))
                    },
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
                let start = owner_name.1;
                assert_eq!(&text[start..start + 3], ": (");
                let replacement = replace(
                    span(&fixture, (start, start + 3)),
                    original.syntax_kind().clone(),
                );
                assert!(
                    rootlight_adapter_sdk::structural_captured_name_for_fact(
                        "typescript",
                        &replacement,
                        &text[start..start + 3],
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
                    SyntaxKindLabel::new("typescript.type_identifier.definition").unwrap(),
                );
            }
            "wrong-kind" | "unmaterialized" => {
                let outer = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == original.parent().unwrap())
                    .unwrap();
                let label = if mode == "wrong-kind" {
                    "typescript.variable.declaration"
                } else {
                    "typescript.unavailable.declaration"
                };
                *outer = SyntaxFact::new(
                    outer.local_id(),
                    outer.parent(),
                    outer.kind(),
                    outer.span(),
                    outer.depth(),
                    SyntaxKindLabel::new(label).unwrap(),
                );
                if mode == "unmaterialized" {
                    assert!(rootlight_adapter_sdk::structural_entity_kind(outer).is_none());
                }
            }
            "interface-name" | "interface-kind" => {
                let interface = native_fact(
                    &fixture,
                    &parsed,
                    SyntaxFactKind::Declaration,
                    "typescript.interface.declaration",
                    written_range(&text, owner),
                );
                let id = if mode == "interface-kind" {
                    interface.local_id()
                } else {
                    native_fact(
                        &fixture,
                        &parsed,
                        SyntaxFactKind::Occurrence,
                        "typescript.type_identifier.definition",
                        scoped_range(&text, owner, "Owner"),
                    )
                    .local_id()
                };
                let fact = facts.iter_mut().find(|fact| fact.local_id() == id).unwrap();
                let label = if mode == "interface-kind" {
                    "typescript.type_alias.declaration"
                } else {
                    "typescript.property_identifier.definition"
                };
                *fact = SyntaxFact::new(
                    fact.local_id(),
                    fact.parent(),
                    fact.kind(),
                    fact.span(),
                    fact.depth(),
                    SyntaxKindLabel::new(label).unwrap(),
                );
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
                *scope = SyntaxFact::new(
                    scope.local_id(),
                    if mode == "scope-parent" {
                        Some(module)
                    } else {
                        scope.parent()
                    },
                    scope.kind(),
                    scope.span(),
                    scope.depth(),
                    if mode == "scope-label" {
                        SyntaxKindLabel::new("typescript.unavailable.scope").unwrap()
                    } else {
                        scope.syntax_kind().clone()
                    },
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
        assert!(
            !refused
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|at| at.span() == span(&fixture, inside))),
            "{mode}: no owner donation"
        );
        let moved_definition = if mode == "moved-name" {
            let (site, outer) = definition(
                &fixture,
                &refused,
                "inside",
                EntityKind::Field,
                (inside.0, inside.0 + 6),
                outer_full,
            );
            assert_eq!(
                site.syntax_kind,
                "typescript.property_identifier.definition"
            );
            source(
                outer.evidence.source.as_ref().unwrap(),
                &fixture,
                outer_full,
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
                && Some(site.id) != moved_definition),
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
                    .is_some_and(|at| at.span() == span(&fixture, outer_full))
            }));
        }
        if mode == "wrong-label" {
            let (site, _) = definition(
                &fixture,
                &refused,
                "box",
                EntityKind::Field,
                owner_name,
                outer_full,
            );
            assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
        }
        control_field(
            &fixture,
            &parsed,
            &refused,
            &text,
            &WrittenInterfaceReturnField {
                interface_name: "Healthy",
                interface_text: healthy,
                outer_name: "callback",
                outer_text: "callback: () => { retained: boolean }",
                function_type: "() => { retained: boolean }",
                name: "retained",
                property_text: "retained: boolean",
            },
            false,
        );
    }
}

#[test]
fn interface_function_return_fields_rebind_encoded_sources_at_exact_quota() {
    let function = "interface Encoded { readonly callback?: (seed: string) => { readonly \u{3bb}?: string; other: number } }";
    let text = format!("// \u{394}\u{1f642}\r\n{function}\r\n");
    let expected = WrittenInterfaceReturnField {
        interface_name: "Encoded",
        interface_text: function,
        outer_name: "callback",
        outer_text: "readonly callback?: (seed: string) => { readonly \u{3bb}?: string; other: number }",
        function_type: "(seed: string) => { readonly \u{3bb}?: string; other: number }",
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
        let selected = control_case("src/encoded-interface-function-return-fields.ts");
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
