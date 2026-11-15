//! Method intersection properties keep each actual named Parameter carrier.
//! Both Method and NAME Parameter proofs precede the first missing Field.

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

type ByteRange = (usize, usize);
const BYTES: &[u8] = include_bytes!(
    "../fixtures/typescript_parameter_intersection_properties/packages/compiler-sfc/src/babelUtils.ts"
);
const PATH: &str = "packages/compiler-sfc/src/babelUtils.ts";
struct ParameterCase {
    name: ByteRange,
    full: ByteRange,
    annotation: ByteRange,
    intersection: ByteRange,
    object: ByteRange,
    field_name: ByteRange,
    field_full: ByteRange,
}
struct CallableCase {
    name: &'static str,
    name_range: ByteRange,
    full: ByteRange,
    formals: ByteRange,
    body: ByteRange,
    native_kind: &'static str,
    declaration_label: &'static str,
    scope_label: &'static str,
    own_name_label: &'static str,
    entity_kind: EntityKind,
    parameter: ParameterCase,
}
const METHODS: &[CallableCase] = &[
    CallableCase {
        name: "enter",
        name_range: (858, 863),
        full: (858, 2241),
        formals: (863, 930),
        body: (931, 2241),
        native_kind: "method_definition",
        declaration_label: "typescript.method.declaration",
        scope_label: "typescript.method.scope",
        own_name_label: "typescript.property_identifier.definition",
        entity_kind: EntityKind::Method,
        parameter: ParameterCase {
            name: (864, 868),
            full: (864, 903),
            annotation: (868, 903),
            intersection: (870, 903),
            object: (877, 903),
            field_name: (879, 887),
            field_full: (879, 901),
        },
    },
    CallableCase {
        name: "leave",
        name_range: (2248, 2253),
        full: (2248, 2584),
        formals: (2253, 2320),
        body: (2321, 2584),
        native_kind: "method_definition",
        declaration_label: "typescript.method.declaration",
        scope_label: "typescript.method.scope",
        own_name_label: "typescript.property_identifier.definition",
        entity_kind: EntityKind::Method,
        parameter: ParameterCase {
            name: (2254, 2258),
            full: (2254, 2293),
            annotation: (2258, 2293),
            intersection: (2260, 2293),
            object: (2267, 2293),
            field_name: (2269, 2277),
            field_full: (2269, 2291),
        },
    },
];
const HEALTHY: CallableCase = CallableCase {
    name: "markScopeIdentifier",
    name_range: (5601, 5620),
    full: (5592, 5976),
    formals: (5620, 5726),
    body: (5727, 5976),
    native_kind: "function_declaration",
    declaration_label: "typescript.function.declaration",
    scope_label: "typescript.function.scope",
    own_name_label: "typescript.identifier.definition",
    entity_kind: EntityKind::Function,
    parameter: ParameterCase {
        name: (5625, 5629),
        full: (5625, 5664),
        annotation: (5629, 5664),
        intersection: (5631, 5664),
        object: (5638, 5664),
        field_name: (5640, 5648),
        field_full: (5640, 5662),
    },
};
struct CallableCarrier<'a> {
    entity: &'a EntityRecord,
    declaration: &'a SyntaxFact,
    scope: &'a SyntaxFact,
}
struct ParameterCarrier<'a> {
    entity: &'a EntityRecord,
    declaration: &'a SyntaxFact,
    definition: &'a OccurrenceRecord,
}
fn case() -> LanguageCase {
    LanguageCase {
        path: PATH,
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
        "one exact written {kind:?} Definition for {name} at {name_range:?}"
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
            &mut |offset, _| &BYTES[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .expect("bounded independent native parse of the whole original");
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, BYTES.len()));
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
    assert_eq!(fixture.source.content_hash(), content_hash(BYTES));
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

fn imports(tree: &Tree, fixture: &Fixture, parsed: &ParseOutput, output: &AnalysisOutput) {
    let mut cursor = tree.root_node().walk();
    let statements = tree
        .root_node()
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "import_statement")
        .collect::<Vec<_>>();
    assert_eq!(
        statements.len(),
        2,
        "both whole-original imports remain written"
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

fn geometry(tree: &Tree, expected: &CallableCase) {
    let callable = node(tree, expected.full, expected.native_kind);
    let name_kind = if expected.entity_kind == EntityKind::Method {
        "property_identifier"
    } else {
        "identifier"
    };
    let name = node(tree, expected.name_range, name_kind);
    let formals = node(tree, expected.formals, "formal_parameters");
    let body = node(tree, expected.body, "statement_block");
    assert_eq!(callable.child_by_field_name("name"), Some(name));
    assert_eq!(callable.child_by_field_name("parameters"), Some(formals));
    assert_eq!(callable.child_by_field_name("body"), Some(body));
    assert!(callable.child_by_field_name("type_parameters").is_none());
    assert_eq!(&BYTES[name.byte_range()], expected.name.as_bytes());
    if expected.entity_kind == EntityKind::Method {
        let object = node(tree, (851, 2589), "object");
        assert_eq!(callable.parent(), Some(object));
        assert_eq!(object.named_child_count(), 2);
        let arguments = node(tree, (844, 2590), "arguments");
        assert_eq!(object.parent(), Some(arguments));
        let call = node(tree, (831, 2590), "call_expression");
        assert_eq!(arguments.parent(), Some(call));
    }
    let info = &expected.parameter;
    let parameter = node(tree, info.full, "required_parameter");
    let name = node(tree, info.name, "identifier");
    assert_eq!(parameter.parent(), Some(formals));
    assert_eq!(formals.named_child(0), Some(parameter));
    assert_eq!(
        parameter
            .child_by_field_name("pattern")
            .or_else(|| parameter.child_by_field_name("name")),
        Some(name)
    );
    assert_eq!(
        &BYTES[parameter.byte_range()],
        b"node: Node & { scopeIds?: Set<string> }"
    );
    assert_eq!(&BYTES[name.byte_range()], b"node");
    let annotation = node(tree, info.annotation, "type_annotation");
    let intersection = node(tree, info.intersection, "intersection_type");
    let object = node(tree, info.object, "object_type");
    assert_eq!(parameter.child_by_field_name("type"), Some(annotation));
    assert_eq!(annotation.named_child_count(), 1);
    assert_eq!(annotation.named_child(0), Some(intersection));
    assert_eq!(intersection.named_child_count(), 2);
    assert_eq!(intersection.named_child(1), Some(object));
    assert_eq!(object.parent(), Some(intersection));
    let peer = intersection.named_child(0).unwrap();
    assert_eq!(peer.kind(), "type_identifier");
    assert_eq!(&BYTES[peer.byte_range()], b"Node");
    let field = node(tree, info.field_full, "property_signature");
    let field_name = node(tree, info.field_name, "property_identifier");
    assert_eq!(field.parent(), Some(object));
    assert_eq!(object.named_child_count(), 1);
    assert_eq!(object.named_child(0), Some(field));
    assert_eq!(field.child_by_field_name("name"), Some(field_name));
    assert_eq!(&BYTES[field.byte_range()], b"scopeIds?: Set<string>");
    assert_eq!(&BYTES[field_name.byte_range()], b"scopeIds");
    assert_eq!(&BYTES[info.field_name.1..info.field_name.1 + 1], b"?");
}

fn own_name(
    fixture: &Fixture,
    parsed: &ParseOutput,
    declaration: &SyntaxFact,
    label: &str,
    range: ByteRange,
) {
    let name = native_fact(fixture, parsed, SyntaxFactKind::Occurrence, label, range);
    assert_eq!(name.parent(), Some(declaration.local_id()));
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Occurrence
                && fact.parent() == Some(declaration.local_id())
                && fact.syntax_kind().as_str().ends_with(".definition"))
            .count(),
        1
    );
}

fn formal_signature(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    callable: &CallableCarrier<'_>,
    expected: &CallableCase,
) {
    let native = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Signature,
        "typescript.parameters.signature",
        expected.formals,
    );
    assert_eq!(native.parent(), Some(callable.declaration.local_id()));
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
                && lexical.subject() == FactRef::Entity(callable.entity.id)
            {
                assert!(!lexical.is_truncated());
                source(
                    child.evidence.source.as_ref().unwrap(),
                    fixture,
                    expected.formals,
                );
                signatures.push(lexical.text().to_owned());
            }
        }
    }
    assert_eq!(
        signatures.len(),
        1,
        "one actual callable-owned formal Signature"
    );
    assert_eq!(
        signatures[0].as_bytes(),
        &BYTES[expected.formals.0..expected.formals.1]
    );
    assert!(
        !output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "signature-capture-unavailable"
                && gap.source.span() == span(fixture, expected.full))
    );
}

fn callable_carrier<'a>(
    fixture: &Fixture,
    parsed: &'a ParseOutput,
    output: &'a AnalysisOutput,
    expected: &CallableCase,
    native_module: &SyntaxFact,
) -> CallableCarrier<'a> {
    let declaration = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        expected.declaration_label,
        expected.full,
    );
    assert_eq!(
        structural_entity_kind(declaration),
        Some(expected.entity_kind)
    );
    let scope = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Scope,
        expected.scope_label,
        expected.full,
    );
    assert_eq!(declaration.parent(), Some(scope.local_id()));
    own_name(
        fixture,
        parsed,
        declaration,
        expected.own_name_label,
        expected.name_range,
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
    assert!(
        chain
            .iter()
            .any(|fact| fact.local_id() == native_module.local_id())
    );
    let root = chain.last().unwrap();
    assert_eq!(root.kind(), SyntaxFactKind::Root);
    assert_eq!(root.span(), fixture.source.span());
    assert_eq!(root.parent(), None);
    if expected.entity_kind == EntityKind::Method {
        let object_scope = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Scope,
            "typescript.object.scope",
            (851, 2589),
        );
        assert_eq!(scope.parent(), Some(object_scope.local_id()));
        let source_objects =
            super::typescript_object_fields::assert_source_object_bundles(output.document());
        let object_entities = output
            .document()
            .entities
            .iter()
            .filter(|entity| {
                entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span() == object_scope.span())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            object_entities.len(),
            1,
            "one certified written source object"
        );
        assert_eq!(object_entities[0].kind, EntityKind::Struct);
        assert!(source_objects.contains(&object_entities[0].id));
    }
    let (site, entity) = definition(
        fixture,
        output,
        expected.name,
        expected.entity_kind,
        expected.name_range,
        expected.full,
    );
    assert_eq!(site.syntax_kind, expected.own_name_label);
    let parent = actual_container(fixture, parsed, output, declaration, entity);
    owned(fixture, output, site, entity, parent, expected.full);
    let actual = CallableCarrier {
        entity,
        declaration,
        scope,
    };
    formal_signature(fixture, parsed, output, &actual, expected);
    actual
}

fn parameter_carrier<'a>(
    fixture: &Fixture,
    parsed: &'a ParseOutput,
    output: &'a AnalysisOutput,
    callable: &CallableCarrier<'_>,
    expected: &ParameterCase,
) -> ParameterCarrier<'a> {
    let declaration = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.parameter.declaration",
        expected.name,
    );
    assert_eq!(
        structural_entity_kind(declaration),
        Some(EntityKind::Parameter)
    );
    assert_eq!(declaration.parent(), Some(callable.declaration.local_id()));
    own_name(
        fixture,
        parsed,
        declaration,
        "typescript.identifier.definition",
        expected.name,
    );
    let chain = ancestors(parsed, declaration);
    assert_eq!(
        chain
            .iter()
            .find(|fact| fact.kind() == SyntaxFactKind::Scope)
            .unwrap()
            .local_id(),
        callable.scope.local_id()
    );
    let (site, entity) = definition(
        fixture,
        output,
        "node",
        EntityKind::Parameter,
        expected.name,
        expected.name,
    );
    assert_eq!(site.syntax_kind, "typescript.identifier.definition");
    let actual = actual_container(fixture, parsed, output, declaration, entity);
    assert_eq!(
        actual, callable.entity.id,
        "the Parameter belongs to this actual callable, without ancestor donation"
    );
    owned(fixture, output, site, entity, actual, expected.name);
    ParameterCarrier {
        entity,
        declaration,
        definition: site,
    }
}

fn parameter_field(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    parameter: &ParameterCarrier<'_>,
    callable: &CallableCarrier<'_>,
    expected: &ParameterCase,
) -> SymbolId {
    let (site, field) = definition(
        fixture,
        output,
        "scopeIds",
        EntityKind::Field,
        expected.field_name,
        expected.field_full,
    );
    owned(
        fixture,
        output,
        site,
        field,
        parameter.entity.id,
        expected.field_full,
    );
    let declaration = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        expected.field_full,
    );
    // A NAME Parameter cannot enclose the Field; the full callable is its raw parent.
    assert_eq!(declaration.parent(), Some(callable.declaration.local_id()));
    own_name(
        fixture,
        parsed,
        declaration,
        &site.syntax_kind,
        expected.field_name,
    );
    assert_ne!(declaration.parent(), Some(parameter.declaration.local_id()));
    field.id
}

#[test]
fn whole_original_method_parameters_keep_written_intersection_properties() {
    assert_eq!(BYTES.len(), 11162);
    assert_eq!(
        BYTES.windows(2).filter(|pair| *pair == b"\r\n").count(),
        423
    );
    let tree = direct_tree();
    for expected in METHODS.iter().chain(std::iter::once(&HEALTHY)) {
        geometry(&tree, expected);
    }
    let fixture = Fixture::new(case(), BYTES);
    let (parsed, output) = frame(&fixture);
    imports(&tree, &fixture, &parsed, &output);
    let (native_module, module) = whole_module(&fixture, &parsed, &output);
    let mut callable_ids = BTreeSet::new();
    let mut parameter_ids = BTreeSet::new();
    let mut definition_ids = BTreeSet::new();
    let mut scope_ids = BTreeSet::new();
    let mut carriers = Vec::new();
    for expected in METHODS {
        let callable = callable_carrier(&fixture, &parsed, &output, expected, native_module);
        let parameter =
            parameter_carrier(&fixture, &parsed, &output, &callable, &expected.parameter);
        assert!(callable_ids.insert(callable.entity.id));
        assert!(parameter_ids.insert(parameter.entity.id));
        assert!(definition_ids.insert(parameter.definition.id));
        assert!(scope_ids.insert(callable.scope.local_id()));
        carriers.push((callable, parameter));
    }
    assert_eq!(
        (
            callable_ids.len(),
            parameter_ids.len(),
            definition_ids.len(),
            scope_ids.len()
        ),
        (2, 2, 2, 2)
    );
    let healthy = callable_carrier(&fixture, &parsed, &output, &HEALTHY, native_module);
    assert_eq!(healthy.scope.parent(), Some(native_module.local_id()));
    assert_eq!(
        healthy.entity.container,
        Some(ContainerRef::Entity(module.id))
    );
    let healthy_parameter =
        parameter_carrier(&fixture, &parsed, &output, &healthy, &HEALTHY.parameter);
    assert!(parameter_ids.insert(healthy_parameter.entity.id));
    let metadata = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Signature,
        "typescript.parameter_field_owner.signature",
        HEALTHY.parameter.full,
    );
    assert_eq!(metadata.parent(), Some(healthy.declaration.local_id()));
    let healthy_field = parameter_field(
        &fixture,
        &parsed,
        &output,
        &healthy_parameter,
        &healthy,
        &HEALTHY.parameter,
    );
    let (site, _) = definition(
        &fixture,
        &output,
        "scopeIds",
        EntityKind::Field,
        HEALTHY.parameter.field_name,
        HEALTHY.parameter.field_full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.parameter_field.property_identifier.definition"
    );
    // Both actual Method/NAME Parameter carriers and the healthy neighbor precede a missing Field.
    let mut fields = BTreeSet::from([healthy_field]);
    for (expected, (callable, parameter)) in METHODS.iter().zip(&carriers) {
        assert!(fields.insert(parameter_field(
            &fixture,
            &parsed,
            &output,
            parameter,
            callable,
            &expected.parameter
        )));
    }
    assert_eq!(fields.len(), 3);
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
        (if text.starts_with('\u{feff}') { 3 } else { 0 }, text.len())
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

struct WrittenMethodField {
    method: &'static str,
    method_name: &'static str,
    parameter: &'static str,
    parameter_name: &'static str,
    property: &'static str,
    name: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
struct MethodFieldIds {
    method: SymbolId,
    parameter: SymbolId,
    field: SymbolId,
}

fn method_control_field(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    expected: &WrittenMethodField,
    utf16: bool,
) -> MethodFieldIds {
    let physical = |range| physical_range(text, range, utf16);
    let full = written_range(text, expected.method);
    let method_name = (full.0, full.0 + expected.method_name.len());
    assert!(expected.method.starts_with(expected.method_name));
    let param_full = scoped_range(text, expected.method, expected.parameter);
    let param_name = (param_full.0, param_full.0 + expected.parameter_name.len());
    let property = scoped_range(text, expected.parameter, expected.property);
    let start = property.0 + expected.property.find(expected.name).unwrap();
    let field_name = (start, start + expected.name.len());
    let (method_site, method) = definition(
        fixture,
        output,
        expected.method_name,
        EntityKind::Method,
        physical(method_name),
        physical(full),
    );
    assert_eq!(
        method_site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    let method_decl = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.method.declaration",
        physical(full),
    );
    let method_scope = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Scope,
        "typescript.method.scope",
        physical(full),
    );
    assert_eq!(method_decl.parent(), Some(method_scope.local_id()));
    assert!(method_scope.depth() < method_decl.depth());
    let parent = actual_container(fixture, parsed, output, method_decl, method);
    owned(fixture, output, method_site, method, parent, physical(full));
    let (param_site, parameter) = definition(
        fixture,
        output,
        expected.parameter_name,
        EntityKind::Parameter,
        physical(param_name),
        physical(param_name),
    );
    assert_eq!(param_site.syntax_kind, "typescript.identifier.definition");
    owned(
        fixture,
        output,
        param_site,
        parameter,
        method.id,
        physical(param_name),
    );
    let param_decl = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.parameter.declaration",
        physical(param_name),
    );
    assert_eq!(param_decl.parent(), Some(method_decl.local_id()));
    let metadata = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Signature,
        "typescript.parameter_field_owner.signature",
        physical(param_full),
    );
    assert_eq!(metadata.parent(), Some(method_decl.local_id()));
    let formals = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.parent() == Some(method_decl.local_id())
                && fact.syntax_kind().as_str() == "typescript.parameters.signature"
        })
        .collect::<Vec<_>>();
    assert_eq!(formals.len(), 1);
    assert!(formals[0].span().start_byte() < metadata.span().start_byte());
    assert!(metadata.span().end_byte() < formals[0].span().end_byte());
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
                && lexical.subject() == FactRef::Entity(method.id)
            {
                assert!(!lexical.is_truncated());
                assert_eq!(
                    child.evidence.source.as_ref().unwrap().span(),
                    formals[0].span()
                );
                signatures.push(lexical.text().to_owned());
            }
        }
    }
    assert_eq!(
        signatures.len(),
        1,
        "private metadata cannot replace the Method formal Signature"
    );
    assert_eq!(signatures[0], format!("({})", expected.parameter));
    let (site, field) = definition(
        fixture,
        output,
        expected.name,
        EntityKind::Field,
        physical(field_name),
        physical(property),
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
        physical(property),
    );
    let declaration = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        physical(property),
    );
    assert_eq!(declaration.parent(), Some(method_decl.local_id()));
    assert_ne!(declaration.parent(), Some(param_decl.local_id()));
    let chain = ancestors(parsed, declaration);
    assert_eq!(
        chain
            .iter()
            .find(|fact| fact.kind() == SyntaxFactKind::Scope)
            .unwrap()
            .local_id(),
        method_scope.local_id()
    );
    let module = chain
        .iter()
        .find(|fact| fact.kind() == SyntaxFactKind::Module)
        .unwrap();
    assert_eq!(module.span(), fixture.source.span());
    assert_eq!(chain.last().unwrap().kind(), SyntaxFactKind::Root);
    assert_eq!(chain.last().unwrap().span(), fixture.source.span());
    if !utf16 {
        let tree = control_tree(text, fixture.relative.as_str().ends_with(".tsx"));
        assert!(!tree.root_node().has_error());
        let method = node(&tree, full, "method_definition");
        assert_eq!(
            method.child_by_field_name("name").unwrap().byte_range(),
            method_name.0..method_name.1
        );
        assert!(matches!(
            method.parent().unwrap().kind(),
            "class_body" | "object"
        ));
        assert!(method.child_by_field_name("type_parameters").is_none());
        let parameter = tree
            .root_node()
            .named_descendant_for_byte_range(param_full.0, param_full.1)
            .unwrap();
        assert!(matches!(
            parameter.kind(),
            "required_parameter" | "optional_parameter"
        ));
        assert_eq!(parameter.parent(), method.child_by_field_name("parameters"));
        let annotation = parameter.child_by_field_name("type").unwrap();
        let mut cursor = annotation.walk();
        let body = annotation.named_children(&mut cursor).next().unwrap();
        assert_eq!(body.kind(), "intersection_type");
        let property = node(&tree, property, "property_signature");
        assert_eq!(property.parent().unwrap().kind(), "object_type");
    }
    MethodFieldIds {
        method: method.id,
        parameter: parameter.id,
        field: field.id,
    }
}

fn healthy_function_field(fixture: &Fixture, output: &AnalysisOutput, text: &str) {
    let parameter = written_range(text, "healthyArg");
    let (_, owner) = definition(
        fixture,
        output,
        "healthyArg",
        EntityKind::Parameter,
        parameter,
        parameter,
    );
    let full = written_range(text, "retained: boolean");
    let (site, field) = definition(
        fixture,
        output,
        "retained",
        EntityKind::Field,
        (full.0, full.0 + 8),
        full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.parameter_field.property_identifier.definition"
    );
    owned(fixture, output, site, field, owner.id, full);
}

#[test]
fn method_parameter_intersections_keep_actual_method_owners() {
    const CLASS: &str =
        "first(arg: Base & { readonly same?: string }) { const local = arg; return local; }";
    const OBJECT: &str = "second(arg?: { same: number } & Tail<string>) { return arg; }";
    const MULTIPLE: &str = "third(arg: { left: string } & Middle & { right?: number }) {}";
    const OPAQUE: &str =
        "fourth(arg: Box<{ opaque: boolean }> & { own: number }): number { return arg.own; }";
    let cases = [
        WrittenMethodField {
            method: CLASS,
            method_name: "first",
            parameter: "arg: Base & { readonly same?: string }",
            parameter_name: "arg",
            property: "readonly same?: string",
            name: "same",
        },
        WrittenMethodField {
            method: OBJECT,
            method_name: "second",
            parameter: "arg?: { same: number } & Tail<string>",
            parameter_name: "arg",
            property: "same: number",
            name: "same",
        },
        WrittenMethodField {
            method: MULTIPLE,
            method_name: "third",
            parameter: "arg: { left: string } & Middle & { right?: number }",
            parameter_name: "arg",
            property: "left: string",
            name: "left",
        },
        WrittenMethodField {
            method: MULTIPLE,
            method_name: "third",
            parameter: "arg: { left: string } & Middle & { right?: number }",
            parameter_name: "arg",
            property: "right?: number",
            name: "right",
        },
        WrittenMethodField {
            method: OPAQUE,
            method_name: "fourth",
            parameter: "arg: Box<{ opaque: boolean }> & { own: number }",
            parameter_name: "arg",
            property: "own: number",
            name: "own",
        },
    ];
    for path in [
        "src/method-intersections.ts",
        "src/method-intersections.tsx",
    ] {
        for bom in ["", "\u{feff}"] {
            let text = format!(
                "{bom}// \u{394}\u{1f642}\nclass Example {{ {CLASS} {MULTIPLE} }}\nconst object = {{ {OBJECT}, {OPAQUE} }};\nfunction generic<T>(value: T & {{ oldGeneric: string }}) {{}}\nconst arrow = (old: {{ oldDirect: boolean }}) => old;\n"
            );
            let selected = control_case(path);
            let fixture = Fixture::new(selected, text.as_bytes());
            let (parsed, output) = control_frame(&fixture, selected);
            let ids = cases
                .iter()
                .map(|case| method_control_field(&fixture, &parsed, &output, &text, case, false))
                .collect::<Vec<_>>();
            assert_ne!(ids[0].parameter, ids[1].parameter);
            assert_ne!(ids[0].field, ids[1].field);
            assert_eq!(ids[2].parameter, ids[3].parameter);
            for (name, full) in [
                ("oldGeneric", "oldGeneric: string"),
                ("oldDirect", "oldDirect: boolean"),
            ] {
                let range = written_range(&text, full);
                let (site, field) = definition(
                    &fixture,
                    &output,
                    name,
                    EntityKind::Field,
                    (range.0, range.0 + name.len()),
                    range,
                );
                assert_eq!(
                    site.syntax_kind,
                    "typescript.parameter_field.property_identifier.definition"
                );
                assert!(matches!(field.container, Some(ContainerRef::Entity(_))));
            }
            super::typescript_source_type_shapes::assert_opaque_members(
                &fixture, &parsed, &output, "opaque", 1,
            );
            let local = written_range(&text, "local = arg");
            definition(
                &fixture,
                &output,
                "local",
                EntityKind::Variable,
                (local.0, local.0 + 5),
                local,
            );
            let edited = text.replace("readonly same?: string", "readonly same?: boolean");
            let changed = Fixture::new(selected, edited.as_bytes());
            let (parsed, output) = control_frame(&changed, selected);
            let current = WrittenMethodField {
                method: "first(arg: Base & { readonly same?: boolean }) { const local = arg; return local; }",
                parameter: "arg: Base & { readonly same?: boolean }",
                property: "readonly same?: boolean",
                ..cases[0]
            };
            method_control_field(&changed, &parsed, &output, &edited, &current, false);
        }
    }
}

#[test]
fn method_parameter_intersections_refuse_unproved_method_carriers() {
    use rootlight_adapter_sdk::{SyntaxKindLabel, testkit::MockParseProvider};
    const HEALTHY: &str = "function healthy(healthyArg: { retained: boolean }) {}";
    for (wrong, opaque_members) in [
        ("class Wrong { method(arg: { hidden: string }) {} }", 1),
        (
            "class Wrong { constructor(arg: Base & { hidden: string }) {} }",
            0,
        ),
        (
            "class Wrong { async method(arg: Base & { hidden: string }) {} }",
            0,
        ),
        (
            "class Wrong { static method(arg: Base & { hidden: string }) {} }",
            0,
        ),
        (
            "class Wrong { *method(arg: Base & { hidden: string }) {} }",
            0,
        ),
        (
            "class Wrong { private method(arg: Base & { hidden: string }) {} }",
            0,
        ),
        (
            "class Wrong { #method(arg: Base & { hidden: string }) {} }",
            0,
        ),
        (
            "class Wrong { [name](arg: Base & { hidden: string }) {} }",
            0,
        ),
        (
            "const wrong = { 'method'(arg: Base & { hidden: string }) {} };",
            0,
        ),
        (
            "class Wrong { method<T>(arg: T & { hidden: string }) {} }",
            0,
        ),
        (
            "class Wrong { method(arg: Base & { hidden: string }): void; }",
            1,
        ),
        (
            "const wrong = { set method(arg: Base & { hidden: string }) {} };",
            0,
        ),
        (
            "const wrong = { method(arg: Base & ({ hidden: string })) {} };",
            0,
        ),
        (
            "const wrong = { method(arg: Base & { hidden: string } | null) {} };",
            1,
        ),
        (
            "const wrong = { method(arg: Base & Box<{ hidden: string }>) {} };",
            1,
        ),
        (
            "const wrong = { method(...arg: (Base & { hidden: string })[]) {} };",
            0,
        ),
        (
            "const wrong = { method(arg: Base & { hidden: string } = value) {} };",
            0,
        ),
        (
            "const wrong = { method({ arg }: Base & { hidden: string }) {} };",
            0,
        ),
        (
            r"const wrong = { method(a\u0072g: Base & { hidden: string }) {} };",
            0,
        ),
        (
            "const wrong = { method(arg: { hidden: string } & { hidden: number }) {} };",
            0,
        ),
        (
            r"const wrong = { method(arg: { hidden: string } & { h\u0069dden: number }) {} };",
            0,
        ),
        ("const wrong = { method(arg: Base & { hidden: }) {} };", 0),
    ] {
        let text = format!("{wrong}\n{HEALTHY}\n");
        let selected = control_case("src/refused-method-intersections.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture,
            &parsed,
            &output,
            "hidden",
            opaque_members,
        );
        healthy_function_field(&fixture, &output, &text);
    }
    const METHOD: &str = "method(arg: Base & { inside: string }) {}";
    let text = format!("class Owner {{ {METHOD} }}\n{HEALTHY}\n");
    let selected = control_case("src/malformed-method-carrier.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    let expected = WrittenMethodField {
        method: METHOD,
        method_name: "method",
        parameter: "arg: Base & { inside: string }",
        parameter_name: "arg",
        property: "inside: string",
        name: "inside",
    };
    method_control_field(&fixture, &parsed, &output, &text, &expected, false);
    let full = written_range(&text, METHOD);
    let method = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.method.declaration",
        full,
    );
    let own = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Occurrence,
        "typescript.property_identifier.definition",
        (full.0, full.0 + 6),
    );
    let scope = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Scope,
        "typescript.method.scope",
        full,
    );
    let formals = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.parent() == Some(method.local_id())
                && fact.syntax_kind().as_str() == "typescript.parameters.signature"
        })
        .unwrap();
    let native = provider();
    let budget = limits();
    for mode in [
        "missing-own-definition",
        "duplicate-own-definition",
        "wrong-own-label",
        "moved-own-definition",
        "unmaterialized-method",
        "wrong-method-kind",
        "wrong-scope-label",
        "wrong-scope-full",
        "wrong-scope-kind",
        "missing-formals",
        "duplicate-formals",
    ] {
        let mut facts = parsed.facts().to_vec();
        let next = facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1;
        let original = if mode.contains("scope") {
            scope
        } else if mode.contains("formals") {
            formals
        } else if mode.contains("method") {
            method
        } else {
            own
        };
        let mut replacement = SyntaxFact::new(
            original.local_id(),
            original.parent(),
            original.kind(),
            original.span(),
            original.depth(),
            original.syntax_kind().clone(),
        );
        match mode {
            "missing-own-definition" => facts.retain(|fact| fact.local_id() != own.local_id()),
            "missing-formals" => facts.retain(|fact| fact.local_id() != formals.local_id()),
            "duplicate-own-definition" | "duplicate-formals" => facts.push(SyntaxFact::new(
                next,
                original.parent(),
                original.kind(),
                original.span(),
                original.depth(),
                original.syntax_kind().clone(),
            )),
            "wrong-own-label" => {
                replacement = SyntaxFact::new(
                    own.local_id(),
                    own.parent(),
                    own.kind(),
                    own.span(),
                    own.depth(),
                    SyntaxKindLabel::new("typescript.identifier.definition").unwrap(),
                )
            }
            "moved-own-definition" => {
                replacement = SyntaxFact::new(
                    own.local_id(),
                    own.parent(),
                    own.kind(),
                    span(&fixture, written_range(&text, "inside")),
                    own.depth(),
                    own.syntax_kind().clone(),
                )
            }
            "unmaterialized-method" | "wrong-method-kind" => {
                let label = if mode == "unmaterialized-method" {
                    "typescript.unavailable.declaration"
                } else {
                    "typescript.variable.declaration"
                };
                replacement = SyntaxFact::new(
                    method.local_id(),
                    method.parent(),
                    method.kind(),
                    method.span(),
                    method.depth(),
                    SyntaxKindLabel::new(label).unwrap(),
                );
                if mode == "unmaterialized-method" {
                    assert!(structural_entity_kind(&replacement).is_none());
                }
            }
            "wrong-scope-label" => {
                replacement = SyntaxFact::new(
                    scope.local_id(),
                    scope.parent(),
                    scope.kind(),
                    scope.span(),
                    scope.depth(),
                    SyntaxKindLabel::new("typescript.function.scope").unwrap(),
                )
            }
            "wrong-scope-full" => {
                let class_full = (0, text.find("\n").unwrap());
                replacement = SyntaxFact::new(
                    scope.local_id(),
                    scope.parent(),
                    scope.kind(),
                    span(&fixture, class_full),
                    scope.depth(),
                    scope.syntax_kind().clone(),
                );
            }
            "wrong-scope-kind" => {
                replacement = SyntaxFact::new(
                    scope.local_id(),
                    scope.parent(),
                    SyntaxFactKind::Comment,
                    scope.span(),
                    scope.depth(),
                    scope.syntax_kind().clone(),
                )
            }
            _ => unreachable!(),
        }
        if !mode.starts_with("missing-") && !mode.starts_with("duplicate-") {
            let replacement_id = replacement.local_id();
            *facts
                .iter_mut()
                .find(|fact| fact.local_id() == replacement_id)
                .unwrap() = replacement;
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
        assert!(!refused.document().entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside"), "{mode}");
        assert!(
            !refused.document().occurrences.iter().any(|site| site.role
                == OccurrenceRole::Definition
                && site.source.span() == span(&fixture, written_range(&text, "inside"))
                && site.syntax_kind == "typescript.parameter_field.property_identifier.definition"),
            "{mode}"
        );
        if mode == "moved-own-definition" {
            definition(
                &fixture,
                &refused,
                "inside",
                EntityKind::Method,
                written_range(&text, "inside"),
                full,
            );
        }
        healthy_function_field(&fixture, &refused, &text);
    }
}

#[test]
fn method_parameter_intersections_rebind_encoded_sources_at_exact_quota() {
    const METHOD: &str =
        "encoded(arg: { readonly \u{3bb}?: string } & Tail<string>) { return arg; }";
    let text = format!("// \u{394}\u{1f642}\r\nclass Encoded {{ {METHOD} }}\r\n");
    let expected = WrittenMethodField {
        method: METHOD,
        method_name: "encoded",
        parameter: "arg: { readonly \u{3bb}?: string } & Tail<string>",
        parameter_name: "arg",
        property: "readonly \u{3bb}?: string",
        name: "\u{3bb}",
    };
    for (encoding, little) in [
        ("utf-8", None),
        ("utf-16le", Some(true)),
        ("utf-16be", Some(false)),
    ] {
        let raw = if let Some(little) = little {
            let mut bytes = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in text.encode_utf16() {
                bytes.extend_from_slice(&if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            bytes
        } else {
            text.as_bytes().to_vec()
        };
        let selected = control_case("src/encoded-method-intersection.ts");
        let fixture = Fixture::new(selected, &raw);
        let native = Arc::new(provider());
        let frontend = analyzer(&native, selected);
        let budget = limits();
        let encoding = EncodingId::new(encoding).unwrap();
        let input = control_request(&fixture, selected, encoding.clone(), &budget);
        let required = native
            .required_syntax_fact_count(&input.to_parse_request(), &deadline())
            .unwrap();
        assert!(required > 1);
        let exact = limits_with_syntax_records(required);
        let exact_input = control_request(&fixture, selected, encoding.clone(), &exact);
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
        let ids = method_control_field(
            &fixture,
            &parsed,
            &fresh,
            &text,
            &expected,
            little.is_some(),
        );
        validate_ir_document(fresh.document(), exact.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(fresh.document().files[0].content_hash, content_hash(&raw));
        let next = fixture.next_generation();
        let next_input = control_request(&next, selected, encoding.clone(), &exact);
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
            method_control_field(&next, &parsed, &replay, &text, &expected, little.is_some()),
            ids
        );
        assert_ne!(next.source.generation(), fixture.source.generation());
        assert!(
            replay
                .document()
                .occurrences
                .iter()
                .all(|site| site.source.generation() == next.source.generation())
        );
        validate_ir_document(replay.document(), exact.ir(), &ExtensionSupport::default()).unwrap();
        let short = limits_with_syntax_records(required - 1);
        let error = frontend
            .analyze_and_capture(
                &control_request(&fixture, selected, encoding, &short),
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
