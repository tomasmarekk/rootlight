//! Ordinary return-operator properties retain their actual named Function owner.
//! Every Function carrier and formal Signature precedes the first missing Field.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind, OccurrenceRecord};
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
struct Original {
    path: &'static str,
    bytes: &'static [u8],
    length: usize,
    crlf: usize,
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    kind: &'static str,
    declaration_label: &'static str,
    scope_label: &'static str,
    parameters: (usize, usize),
    return_type: (usize, usize),
    operator_kind: &'static str,
    operator: (usize, usize),
    object: (usize, usize),
    peer_kind: &'static str,
    peer: (usize, usize),
    peer_text: &'static str,
    body: Option<(usize, usize)>,
    raw_header: &'static str,
    property: Property,
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "src/core/instance/render-helpers/resolve-scoped-slots.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_function_return_operator_properties/src/core/instance/render-helpers/resolve-scoped-slots.ts"
        ),
        length: 880,
        crlf: 30,
        name: "resolveScopedSlots",
        name_span: (107, 125),
        full: (98, 878),
        kind: "function_declaration",
        declaration_label: "typescript.function.declaration",
        scope_label: "typescript.function.scope",
        parameters: (125, 277),
        return_type: (277, 329),
        operator_kind: "intersection_type",
        operator: (279, 329),
        object: (279, 299),
        peer_kind: "object_type",
        peer: (302, 329),
        peer_text: "{ [key: string]: Function }",
        body: Some((330, 878)),
        raw_header: "function resolveScopedSlots(\r\n  fns: ScopedSlotsData,\r\n  res?: Record<string, any>,\r\n  // the following are added in 2.6\r\n  hasDynamicKeys?: boolean,\r\n  contentHashKey?: number\r\n): { $stable: boolean } & { [key: string]: Function } ",
        property: Property {
            name: "$stable",
            name_span: (281, 288),
            full: (281, 297),
            text: "$stable: boolean",
        },
    },
    Original {
        path: "src/v3/currentInstance.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_function_return_operator_properties/src/v3/currentInstance.ts"
        ),
        length: 729,
        crlf: 23,
        name: "getCurrentInstance",
        name_span: (413, 431),
        full: (404, 523),
        kind: "function_declaration",
        declaration_label: "typescript.function.declaration",
        scope_label: "typescript.function.scope",
        parameters: (431, 433),
        return_type: (433, 462),
        operator_kind: "union_type",
        operator: (435, 462),
        object: (435, 455),
        peer_kind: "literal_type",
        peer: (458, 462),
        peer_text: "null",
        body: Some((463, 523)),
        raw_header: "function getCurrentInstance(): { proxy: Component } | null ",
        property: Property {
            name: "proxy",
            name_span: (437, 442),
            full: (437, 453),
            text: "proxy: Component",
        },
    },
    Original {
        path: "types/v3-manual-apis.d.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_function_return_operator_properties/types/v3-manual-apis.d.ts"
        ),
        length: 354,
        crlf: 10,
        name: "getCurrentInstance",
        name_span: (113, 131),
        full: (104, 156),
        kind: "function_signature",
        declaration_label: "typescript.function_signature.declaration",
        scope_label: "typescript.function_signature.scope",
        parameters: (131, 133),
        return_type: (133, 156),
        operator_kind: "union_type",
        operator: (135, 156),
        object: (135, 149),
        peer_kind: "literal_type",
        peer: (152, 156),
        peer_text: "null",
        body: None,
        raw_header: "function getCurrentInstance(): { proxy: Vue } | null",
        property: Property {
            name: "proxy",
            name_span: (137, 142),
            full: (137, 147),
            text: "proxy: Vue",
        },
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

fn independent_geometry(info: &Original) {
    assert_eq!(info.bytes.len(), info.length);
    assert_eq!(
        info.bytes
            .windows(2)
            .filter(|pair| *pair == b"\r\n")
            .count(),
        info.crlf
    );
    assert_eq!(
        &info.bytes[info.name_span.0..info.name_span.1],
        info.name.as_bytes()
    );
    let header_end = info.body.map_or(info.full.1, |body| body.0);
    assert_eq!(
        &info.bytes[info.full.0..header_end],
        info.raw_header.as_bytes()
    );
    let tree = direct_tree(info);
    let function = node(&tree, info.full, info.kind);
    let name = node(&tree, info.name_span, "identifier");
    let parameters = node(&tree, info.parameters, "formal_parameters");
    let annotation = node(&tree, info.return_type, "type_annotation");
    let operator = node(&tree, info.operator, info.operator_kind);
    let object = node(&tree, info.object, "object_type");
    assert_eq!(operator.named_child(0), Some(object));
    let peer = operator.named_child(1).unwrap();
    assert_eq!(peer.kind(), info.peer_kind);
    assert_eq!((peer.start_byte(), peer.end_byte()), info.peer);
    assert!(!peer.has_error() && !peer.is_missing() && !peer.is_error());
    assert_eq!(function.child_by_field_name("name"), Some(name));
    assert_eq!(function.child_by_field_name("parameters"), Some(parameters));
    assert_eq!(
        function.child_by_field_name("return_type"),
        Some(annotation)
    );
    assert!(function.child_by_field_name("type_parameters").is_none());
    assert_eq!(name.parent(), Some(function));
    assert_eq!(parameters.parent(), Some(function));
    assert_eq!(annotation.parent(), Some(function));
    assert_eq!(annotation.named_child_count(), 1);
    assert_eq!(annotation.named_child(0), Some(operator));
    assert_eq!(operator.parent(), Some(annotation));
    assert_eq!(object.parent(), Some(operator));
    assert_eq!(peer.parent(), Some(operator));
    assert_eq!(operator.named_child_count(), 2);
    assert_ne!(object, peer);
    assert_eq!(&info.bytes[peer.byte_range()], info.peer_text.as_bytes());
    assert!(info.parameters.1 <= info.return_type.0);
    match info.body {
        Some(range) => {
            assert_eq!(info.kind, "function_declaration");
            let body = node(&tree, range, "statement_block");
            assert_eq!(function.child_by_field_name("body"), Some(body));
            assert_eq!(body.parent(), Some(function));
            assert!(info.return_type.1 < range.0);
            assert_eq!(range.1, info.full.1);
        }
        None => {
            assert_eq!(info.kind, "function_signature");
            assert!(function.child_by_field_name("body").is_none());
            assert_eq!(info.return_type.1, info.full.1);
        }
    }
    let export = function.parent().unwrap();
    assert_eq!(export.kind(), "export_statement");
    assert_eq!(export.child_by_field_name("declaration"), Some(function));
    assert_eq!(export.parent(), Some(tree.root_node()));
    let property = node(&tree, info.property.full, "property_signature");
    let name = node(&tree, info.property.name_span, "property_identifier");
    assert_eq!(property.parent(), Some(object));
    assert_eq!(property.child_by_field_name("name"), Some(name));
    assert_eq!(
        &info.bytes[name.byte_range()],
        info.property.name.as_bytes()
    );
    assert_eq!(
        &info.bytes[property.byte_range()],
        info.property.text.as_bytes()
    );
    assert_eq!(object.named_child_count(), 1);
    assert_eq!(object.named_child(0), Some(property));
    assert_eq!(object.child(0).unwrap().kind(), "{");
    let last = u32::try_from(object.child_count().checked_sub(1).unwrap()).unwrap();
    assert_eq!(object.child(last).unwrap().kind(), "}");
    if info.operator_kind == "intersection_type" {
        assert_eq!(peer.kind(), "object_type");
        let index = node(&tree, (304, 327), "index_signature");
        assert_eq!(index.parent(), Some(peer));
        assert_eq!(peer.named_child_count(), 1);
        assert_eq!(peer.named_child(0), Some(index));
    } else {
        assert_eq!(info.operator_kind, "union_type");
        assert_eq!(peer.kind(), "literal_type");
        assert_eq!(info.peer_text, "null");
    }
}

fn own_signature(fixture: &Fixture, output: &AnalysisOutput, function: SymbolId, info: &Original) {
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
                && lexical.subject() == FactRef::Entity(function)
            {
                assert!(!lexical.is_truncated());
                source(
                    child.evidence.source.as_ref().unwrap(),
                    fixture,
                    info.parameters,
                );
                signatures.push(lexical.text().to_owned());
            }
        }
    }
    assert_eq!(
        signatures.len(),
        1,
        "one existing exact Function-owned formal Signature"
    );
    assert_eq!(
        signatures[0].as_bytes(),
        &info.bytes[info.parameters.0..info.parameters.1]
    );
    assert!(
        !output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "signature-capture-unavailable"
                && gap.source.span() == span(fixture, info.full))
    );
}

#[test]
fn whole_original_return_operators_keep_written_properties_under_functions() {
    assert_eq!(ORIGINALS.len(), 3);
    assert_eq!(
        ORIGINALS.iter().map(|info| info.bytes.len()).sum::<usize>(),
        1_963
    );
    let mut frames = Vec::new();
    let mut functions = BTreeSet::new();
    let mut function_definitions = BTreeSet::new();
    for info in ORIGINALS {
        independent_geometry(info);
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
        let module = modules[0];
        assert_eq!(module.language, "typescript");
        assert_eq!(
            module.container,
            Some(ContainerRef::File(fixture.source.span().file()))
        );
        let declaration = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            info.declaration_label,
            info.full,
        );
        let scope = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Scope,
            info.scope_label,
            info.full,
        );
        assert_eq!(declaration.parent(), Some(scope.local_id()));
        let native_module = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == scope.parent())
            .unwrap();
        assert_eq!(native_module.kind(), SyntaxFactKind::Module);
        assert_eq!(native_module.span(), fixture.source.span());
        let root = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == native_module.parent())
            .unwrap();
        assert_eq!(root.kind(), SyntaxFactKind::Root);
        assert_eq!(root.span(), fixture.source.span());
        assert_eq!(root.parent(), None);
        let name = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            "typescript.identifier.definition",
            info.name_span,
        );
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
        let (site, function) = definition(
            &fixture,
            &output,
            info.name,
            EntityKind::Function,
            info.name_span,
            info.full,
        );
        assert_eq!(site.syntax_kind, "typescript.identifier.definition");
        owned(&fixture, &output, site, function, module.id, info.full);
        let signature = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Signature,
            "typescript.parameters.signature",
            info.parameters,
        );
        assert_eq!(signature.parent(), Some(declaration.local_id()));
        own_signature(&fixture, &output, function.id, info);
        assert!(
            functions.insert(function.id),
            "all three actual Functions remain distinct"
        );
        assert!(function_definitions.insert(site.id));
        frames.push((info, fixture, parsed, output));
    }
    // All actual Function carriers and formal Signatures precede a missing Field.
    assert_eq!((functions.len(), function_definitions.len()), (3, 3));
    let mut fields = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for (info, fixture, parsed, output) in &frames {
        let (_, function) = definition(
            fixture,
            output,
            info.name,
            EntityKind::Function,
            info.name_span,
            info.full,
        );
        let native_function = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            info.declaration_label,
            info.full,
        );
        let expected = &info.property;
        let (site, field) = definition(
            fixture,
            output,
            expected.name,
            EntityKind::Field,
            expected.name_span,
            expected.full,
        );
        owned(fixture, output, site, field, function.id, expected.full);
        assert!(
            fields.insert(field.id),
            "each actual Function owns its distinct written Field"
        );
        assert!(
            definitions.insert(site.id),
            "each authored property has its own Definition FactId"
        );
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            expected.full,
        );
        assert_eq!(declaration.parent(), Some(native_function.local_id()));
        let name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            expected.name_span,
        );
        assert_eq!(name.parent(), Some(declaration.local_id()));
    }
    assert_eq!((fields.len(), definitions.len()), (3, 3));
    assert!(fields.is_disjoint(&functions));
}

struct WrittenReturnField<'a> {
    function_name: &'a str,
    function_text: &'a str,
    parameters: &'a str,
    name: &'a str,
    property_text: &'a str,
    bodyless: bool,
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

fn control_field(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    expected: &WrittenReturnField<'_>,
    utf16: bool,
) -> SymbolId {
    let full = written_range(text, expected.function_text);
    let start = full.0 + expected.function_text.find(expected.function_name).unwrap();
    let (site, function) = definition(
        fixture,
        output,
        expected.function_name,
        EntityKind::Function,
        physical_range(text, (start, start + expected.function_name.len()), utf16),
        physical_range(text, full, utf16),
    );
    assert_eq!(site.syntax_kind, "typescript.identifier.definition");
    let Some(ContainerRef::Entity(parent)) = function.container else {
        panic!("actual named Function container")
    };
    owned(
        fixture,
        output,
        site,
        function,
        parent,
        physical_range(text, full, utf16),
    );
    let parameters = physical_range(
        text,
        scoped_range(text, expected.function_text, expected.parameters),
        utf16,
    );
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
                source(child.evidence.source.as_ref().unwrap(), fixture, parameters);
                signatures.push(lexical.text().to_owned());
            }
        }
    }
    assert_eq!(signatures, [expected.parameters]);
    let property = scoped_range(text, expected.function_text, expected.property_text);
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
        "typescript.function_return_field.property_identifier.definition"
    );
    owned(fixture, output, site, field, function.id, field_full);
    let native = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str()
                    == if expected.bodyless {
                        "typescript.function_signature.declaration"
                    } else {
                        "typescript.function.declaration"
                    }
                && fact.span() == span(fixture, physical_range(text, full, utf16))
        })
        .collect::<Vec<_>>();
    assert_eq!(native.len(), 1);
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(fixture, field_full)
                && fact.parent() == Some(native[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(declarations.len(), 1);
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == site.syntax_kind
                && fact.span() == span(fixture, field_name)
                && fact.parent() == Some(declarations[0].local_id()))
            .count(),
        1
    );
    field.id
}

fn legacy_alias_union_repeats(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
) {
    let alias_text = "type KeptAlias = { repeated: string } | { repeated: number };";
    let full = written_range(text, alias_text);
    let name = (full.0 + 5, full.0 + 5 + "KeptAlias".len());
    let (site, alias) = definition(
        fixture,
        output,
        "KeptAlias",
        EntityKind::TypeAlias,
        name,
        full,
    );
    let Some(ContainerRef::Entity(module)) = alias.container else {
        panic!("actual Alias Module")
    };
    owned(fixture, output, site, alias, module, full);
    let first = scoped_range(text, alias_text, "repeated: string");
    let (site, entity) = definition(
        fixture,
        output,
        "repeated",
        EntityKind::Field,
        (first.0, first.0 + 8),
        first,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.type_alias.property_identifier.definition"
    );
    assert_eq!(entity.container, Some(ContainerRef::Entity(alias.id)));
    let mut facts = BTreeSet::new();
    let mut edges = BTreeSet::new();
    for property in ["repeated: string", "repeated: number"] {
        let range = scoped_range(text, alias_text, property);
        let sites = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span() == span(fixture, (range.0, range.0 + 8))
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: entity.id }
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.type_alias.property_identifier.definition"
        );
        assert_eq!(site.enclosing, Some(alias.id));
        source(site.evidence.source.as_ref().unwrap(), fixture, range);
        assert!(facts.insert(site.id));
        let matching = output
            .document()
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(alias.id)
                    && edge.object == RelationEndpoint::Entity(entity.id)
                    && edge
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|at| at.span() == span(fixture, range))
            })
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1);
        assert!(edges.insert(matching[0].id));
        let declaration = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            range,
        );
        let own_name = native_fact(
            fixture,
            parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            (range.0, range.0 + 8),
        );
        assert_eq!(own_name.parent(), Some(declaration.local_id()));
    }
    assert_eq!((facts.len(), edges.len()), (2, 2));
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|field| field.kind == EntityKind::Field
                && field.canonical_name == "repeated"
                && field.container == Some(ContainerRef::Entity(alias.id)))
            .count(),
        1
    );
}

#[test]
fn function_return_operators_keep_actual_named_owners_and_bindings() {
    let left = "function left(seed: string, callable: () => void): { readonly shared?: number } & Other & { unique: string } { callable(); const shared = seed; return {} as any; }";
    let right =
        "function right(seed: number): null | { shared: string } | Box<Other> { return null; }";
    let declared =
        "function declared(seed: boolean): { shared: boolean } | null | { second: number }";
    let intersected = "function intersected(seed: string): Other & { shared: string }";
    let direct = "function direct<T>(seed: T): { kept: T } { return { kept: seed }; }";
    for path in [
        "src/function-return-operators.ts",
        "src/function-return-operators.tsx",
    ] {
        let jsx = if path.ends_with(".tsx") {
            "const view = <div />;"
        } else {
            ""
        };
        let text = format!(
            "type Other = {{ opaque: unknown }}; type Box<T> = T;\n{left}\n{right}\ndeclare {declared}\ndeclare {intersected}\n{direct}\ntype KeptAlias = {{ repeated: string }} | {{ repeated: number }};\nleft('x', () => {{}});\n{jsx}\n"
        );
        let tree = control_tree(&text, path.ends_with(".tsx"));
        assert!(!tree.root_node().has_error());
        let selected = control_case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let mut fields = BTreeSet::new();
        for (name, function_text, parameters, property_text, field_name, bodyless) in [
            (
                "left",
                left,
                "(seed: string, callable: () => void)",
                "readonly shared?: number",
                "shared",
                false,
            ),
            (
                "left",
                left,
                "(seed: string, callable: () => void)",
                "unique: string",
                "unique",
                false,
            ),
            (
                "right",
                right,
                "(seed: number)",
                "shared: string",
                "shared",
                false,
            ),
            (
                "declared",
                declared,
                "(seed: boolean)",
                "shared: boolean",
                "shared",
                true,
            ),
            (
                "declared",
                declared,
                "(seed: boolean)",
                "second: number",
                "second",
                true,
            ),
            (
                "intersected",
                intersected,
                "(seed: string)",
                "shared: string",
                "shared",
                true,
            ),
            ("direct", direct, "(seed: T)", "kept: T", "kept", false),
        ] {
            let expected = WrittenReturnField {
                function_name: name,
                function_text,
                parameters,
                name: field_name,
                property_text,
                bodyless,
            };
            let id = control_field(&fixture, &parsed, &output, &text, &expected, false);
            assert!(fields.insert(id));
            if name != "direct" {
                let property = node(
                    &tree,
                    scoped_range(&text, function_text, property_text),
                    "property_signature",
                );
                let object = property.parent().unwrap();
                assert_eq!(object.kind(), "object_type");
                let operator = object.parent().unwrap().kind();
                assert!(matches!(operator, "intersection_type" | "union_type"));
                let mut value = object;
                while let Some(parent) = value.parent().filter(|parent| parent.kind() == operator) {
                    value = parent;
                }
                let annotation = value.parent().unwrap();
                assert_eq!(annotation.kind(), "type_annotation");
                let function = annotation.parent().unwrap();
                assert_eq!(
                    function.child_by_field_name("return_type"),
                    Some(annotation)
                );
                assert_eq!(
                    function.kind(),
                    if bodyless {
                        "function_signature"
                    } else {
                        "function_declaration"
                    }
                );
            }
        }
        assert_eq!(fields.len(), 7);
        legacy_alias_union_repeats(&fixture, &parsed, &output, &text);
        let local = scoped_range(&text, left, "shared = seed");
        let (_, variable) = definition(
            &fixture,
            &output,
            "shared",
            EntityKind::Variable,
            (local.0, local.0 + 6),
            local,
        );
        assert!(!fields.contains(&variable.id));
        let parameters = scoped_range(&text, left, "callable: () => void");
        let (_, parameter) = definition(
            &fixture,
            &output,
            "callable",
            EntityKind::Parameter,
            (parameters.0, parameters.0 + 8),
            (parameters.0, parameters.0 + 8),
        );
        assert!(!fields.contains(&parameter.id));
        for name in ["callable", "left"] {
            let call = if name == "callable" {
                scoped_range(&text, left, "callable()")
            } else {
                written_range(&text, "left('x', () => {})")
            };
            let sites = output
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::CallSite
                        && site.source.span() == span(&fixture, (call.0, call.0 + name.len()))
                })
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            assert!(
                !matches!(sites[0].target, OccurrenceTarget::Resolved { symbol } if fields.contains(&symbol))
            );
        }
        let changed_left = left.replace("readonly shared?: number", "readonly shared?: boolean");
        let changed = format!("// offset edit\n{}", text.replace(left, &changed_left));
        let next = Fixture::new(selected, changed.as_bytes());
        let (next_parsed, next_output) = control_frame(&next, selected);
        let first = WrittenReturnField {
            function_name: "left",
            function_text: left,
            parameters: "(seed: string, callable: () => void)",
            name: "shared",
            property_text: "readonly shared?: number",
            bodyless: false,
        };
        let updated = WrittenReturnField {
            function_text: &changed_left,
            property_text: "readonly shared?: boolean",
            ..first
        };
        assert_eq!(
            control_field(&fixture, &parsed, &output, &text, &first, false),
            control_field(&next, &next_parsed, &next_output, &changed, &updated, false)
        );
    }
}

fn refused_operator_annotations() {
    let healthy = "function healthy(): { retained: boolean } { return { retained: true }; }";
    for (refused, recovery, opaque_members) in [
        (
            "function wrong(): ({ hidden: string } | null) { return null; }",
            false,
            0,
        ),
        (
            "function wrong(): Array<{ hidden: string }> | null { return null; }",
            false,
            1,
        ),
        (
            "function wrong(): { hidden: string }[] | null { return null; }",
            false,
            1,
        ),
        (
            "function wrong(): [ { hidden: string } ] & Other { return [] as any; }",
            false,
            1,
        ),
        (
            "function wrong(): ({ hidden: string } & Other) | null { return null; }",
            false,
            0,
        ),
        (
            "function wrong(): { hidden: string } & Other | null { return null; }",
            false,
            1,
        ),
        (
            "function wrong(): Other & ({ hidden: string } | null) { return {} as any; }",
            false,
            0,
        ),
        (
            "function wrong(): Other extends string ? { hidden: string } : null { return null as any; }",
            false,
            1,
        ),
        (
            "function wrong(): { deeper: { hidden: string } } | null { return null; }",
            false,
            1,
        ),
        (
            "const wrong = (): { hidden: string } | null => null;",
            false,
            1,
        ),
        (
            "const wrong = function(): { hidden: string } | null { return null; };",
            false,
            1,
        ),
        (
            "function* wrong(): { hidden: string } | null { return null; }",
            false,
            1,
        ),
        (
            "class Wrong { wrong(): { hidden: string } | null { return null; } }",
            false,
            1,
        ),
        (
            "interface Wrong { wrong(): { hidden: string } | null }",
            false,
            1,
        ),
        (
            "function wrong(): { hidden: string } | { hidden: number } { return {} as any; }",
            false,
            0,
        ),
        (
            "function wrong(): { hidden: string } & { hidden: number } { return {} as any; }",
            false,
            0,
        ),
        (
            "function wrong(): null | { hidden: string; hidden: number } { return null; }",
            false,
            0,
        ),
        (
            "function wrong(): { hidden: string } | { h\\u0069dden: number } { return {} as any; }",
            false,
            0,
        ),
        (
            "function wrong(): { hidden: string } | { escaped\\u0058: number } { return {} as any; }",
            false,
            0,
        ),
        (
            "function wrong(): { hidden: ; } | null { return null; }",
            true,
            0,
        ),
    ] {
        let text = format!("type Other = unknown;\n{healthy}\n{refused}\n");
        let tree = control_tree(&text, false);
        assert_eq!(tree.root_node().has_error(), recovery, "{refused}");
        let selected = control_case("src/refused-return-operator-fields.ts");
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
            &WrittenReturnField {
                function_name: "healthy",
                function_text: healthy,
                parameters: "()",
                name: "retained",
                property_text: "retained: boolean",
                bodyless: false,
            },
            false,
        );
    }
    for (opaque, opaque_members) in [
        (
            "function opaque(): { retained: boolean } | Box<{ hidden: string }> { return {} as any; }",
            1,
        ),
        (
            "function opaque(): { retained: boolean } & (Other | Box<{ hidden: string }>) { return {} as any; }",
            0,
        ),
    ] {
        let text = format!("type Other = unknown; type Box<T> = T;\n{opaque}\n");
        let tree = control_tree(&text, false);
        assert!(!tree.root_node().has_error());
        let selected = control_case("src/opaque-return-operator-peer.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenReturnField {
                function_name: "opaque",
                function_text: opaque,
                parameters: "()",
                name: "retained",
                property_text: "retained: boolean",
                bodyless: false,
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
    }
}

#[test]
fn function_return_operators_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxFact, SyntaxKindLabel, testkit::MockParseProvider};
    refused_operator_annotations();
    let owner = "function owner(): { inside: string } | null { return null; }";
    let healthy = "function healthy(): { retained: boolean } { return { retained: true }; }";
    let text = format!(
        "{owner}
{healthy}
"
    );
    let selected = control_case("src/retained-function-return-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    control_field(
        &fixture,
        &parsed,
        &output,
        &text,
        &WrittenReturnField {
            function_name: "owner",
            function_text: owner,
            parameters: "()",
            name: "inside",
            property_text: "inside: string",
            bodyless: false,
        },
        false,
    );
    let owner_name = (9, 14);
    assert_eq!(&text[owner_name.0..owner_name.1], "owner");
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
            "unavailable" => {
                let range = (owner_name.1 + 2, owner_name.1 + 5);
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
                let declaration = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == original.parent().unwrap())
                    .unwrap();
                let label = if mode == "wrong-kind" {
                    "typescript.variable.declaration"
                } else {
                    "typescript.unavailable.declaration"
                };
                *declaration = SyntaxFact::new(
                    declaration.local_id(),
                    declaration.parent(),
                    declaration.kind(),
                    declaration.span(),
                    declaration.depth(),
                    SyntaxKindLabel::new(label).unwrap(),
                );
                if mode == "unmaterialized" {
                    assert!(rootlight_adapter_sdk::structural_entity_kind(declaration).is_none());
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
        let inside = scoped_range(&text, owner, "inside: string");
        assert!(!refused.document().entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside"), "{mode}: absent actual Function cannot donate its Module or scope");
        assert!(
            !refused
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition
                    && site.source.span() == span(&fixture, (inside.0, inside.0 + 6))
                    && matches!(site.target, OccurrenceTarget::Resolved { .. })),
            "{mode}"
        );
        assert!(
            refused
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.source.span() == span(&fixture, inside)),
            "{mode}: withheld child remains accounted"
        );
        if mode == "unmaterialized" {
            assert!(!refused.document().entities.iter().any(|entity| {
                entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span() == span(&fixture, (0, owner.len())))
            }));
        }
        if mode == "wrong-label" {
            let (site, _) = definition(
                &fixture,
                &refused,
                "owner",
                EntityKind::Function,
                owner_name,
                (0, owner.len()),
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
            &WrittenReturnField {
                function_name: "healthy",
                function_text: healthy,
                parameters: "()",
                name: "retained",
                property_text: "retained: boolean",
                bodyless: false,
            },
            false,
        );
    }
}

#[test]
fn function_return_operators_rebind_encoded_sources_at_exact_quota() {
    let function = "function encoded(seed: string): { readonly \u{3bb}?: string } | null | { other: number } { return null; }";
    let text = format!("// \u{394}\u{1f642}\r\n{function}\r\n");
    let expected = WrittenReturnField {
        function_name: "encoded",
        function_text: function,
        parameters: "(seed: string)",
        name: "\u{3bb}",
        property_text: "readonly \u{3bb}?: string",
        bodyless: false,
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
        let selected = control_case("src/encoded-function-return-fields.ts");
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
