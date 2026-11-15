//! Written return annotations retain their actual named Function owner.
//! All three existing Functions and signatures precede the missing-field probe.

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
    parameters: (usize, usize),
    return_type: (usize, usize),
    object: (usize, usize),
    body: (usize, usize),
    raw_header: &'static str,
    exported: bool,
    properties: &'static [Property],
}
const ORIGINALS: &[Original] = &[
    Original {
        path: "src/core/util/props.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_function_return_properties/src/core/util/props.ts"
        ),
        length: 6685,
        crlf: 254,
        name: "assertType",
        name_span: (3929, 3939),
        full: (3920, 4728),
        parameters: (3939, 3995),
        return_type: (3995, 4043),
        object: (3997, 4043),
        body: (4044, 4728),
        raw_header: "function assertType(\r\n  value: any,\r\n  type: Function,\r\n  vm?: Component\r\n): {\r\n  valid: boolean\r\n  expectedType: string\r\n} ",
        exported: false,
        properties: &[
            Property {
                name: "valid",
                name_span: (4002, 4007),
                full: (4002, 4016),
                text: "valid: boolean",
            },
            Property {
                name: "expectedType",
                name_span: (4020, 4032),
                full: (4020, 4040),
                text: "expectedType: string",
            },
        ],
    },
    Original {
        path: "src/platforms/web/runtime/transition-util.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_function_return_properties/src/platforms/web/runtime/transition-util.ts"
        ),
        length: 5885,
        crlf: 215,
        name: "getTransitionInfo",
        name_span: (3239, 3256),
        full: (3230, 5173),
        parameters: (3256, 3301),
        return_type: (3301, 3396),
        object: (3303, 3396),
        body: (3397, 5173),
        raw_header: "function getTransitionInfo(\r\n  el: Element,\r\n  expectedType?: string\r\n): {\r\n  type?: string | null\r\n  propCount: number\r\n  timeout: number\r\n  hasTransform: boolean\r\n} ",
        exported: true,
        properties: &[
            Property {
                name: "type",
                name_span: (3308, 3312),
                full: (3308, 3328),
                text: "type?: string | null",
            },
            Property {
                name: "propCount",
                name_span: (3332, 3341),
                full: (3332, 3349),
                text: "propCount: number",
            },
            Property {
                name: "timeout",
                name_span: (3353, 3360),
                full: (3353, 3368),
                text: "timeout: number",
            },
            Property {
                name: "hasTransform",
                name_span: (3372, 3384),
                full: (3372, 3393),
                text: "hasTransform: boolean",
            },
        ],
    },
    Original {
        path: "src/platforms/web/util/class.ts",
        bytes: include_bytes!(
            "../fixtures/typescript_function_return_properties/src/platforms/web/util/class.ts"
        ),
        length: 2300,
        crlf: 87,
        name: "mergeClassData",
        name_span: (836, 850),
        full: (827, 1102),
        parameters: (850, 896),
        return_type: (896, 939),
        object: (898, 939),
        body: (940, 1102),
        raw_header: "function mergeClassData(\r\n  child: VNodeData,\r\n  parent: VNodeData\r\n): {\r\n  staticClass: string\r\n  class: any\r\n} ",
        exported: false,
        properties: &[
            Property {
                name: "staticClass",
                name_span: (903, 914),
                full: (903, 922),
                text: "staticClass: string",
            },
            Property {
                name: "class",
                name_span: (926, 931),
                full: (926, 936),
                text: "class: any",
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
    assert_eq!(
        &info.bytes[info.full.0..info.body.0],
        info.raw_header.as_bytes()
    );
    let tree = direct_tree(info);
    let function = node(&tree, info.full, "function_declaration");
    let name = node(&tree, info.name_span, "identifier");
    let parameters = node(&tree, info.parameters, "formal_parameters");
    let annotation = node(&tree, info.return_type, "type_annotation");
    let object = node(&tree, info.object, "object_type");
    let body = node(&tree, info.body, "statement_block");
    assert_eq!(function.child_by_field_name("name"), Some(name));
    assert_eq!(function.child_by_field_name("parameters"), Some(parameters));
    assert_eq!(
        function.child_by_field_name("return_type"),
        Some(annotation)
    );
    assert_eq!(function.child_by_field_name("body"), Some(body));
    assert_eq!(name.parent(), Some(function));
    assert_eq!(parameters.parent(), Some(function));
    assert_eq!(annotation.parent(), Some(function));
    assert_eq!(body.parent(), Some(function));
    assert_eq!(annotation.named_child_count(), 1);
    assert_eq!(annotation.named_child(0), Some(object));
    assert_eq!(object.parent(), Some(annotation));
    assert!(info.parameters.1 <= info.return_type.0 && info.return_type.1 < info.body.0);
    if info.exported {
        let export = function.parent().unwrap();
        assert_eq!(export.kind(), "export_statement");
        assert_eq!(export.child_by_field_name("declaration"), Some(function));
        assert_eq!(export.parent(), Some(tree.root_node()));
    } else {
        assert_eq!(function.parent(), Some(tree.root_node()));
    }
    assert_eq!(object.child(0).unwrap().kind(), "{");
    let last = u32::try_from(object.child_count().checked_sub(1).unwrap()).unwrap();
    assert_eq!(object.child(last).unwrap().kind(), "}");
    for expected in info.properties {
        let property = node(&tree, expected.full, "property_signature");
        let name = node(&tree, expected.name_span, "property_identifier");
        assert_eq!(property.parent(), Some(object));
        assert_eq!(property.child_by_field_name("name"), Some(name));
        assert_eq!(&info.bytes[name.byte_range()], expected.name.as_bytes());
        assert_eq!(&info.bytes[property.byte_range()], expected.text.as_bytes());
        assert!(
            expected.full.1 < info.body.0,
            "annotation evidence precedes the implementation body"
        );
    }
}

fn own_signature(fixture: &Fixture, output: &AnalysisOutput, function: SymbolId, info: &Original) {
    let signatures = output
        .document()
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            (lexical.kind() == LexicalEvidenceKind::Signature
                && lexical.subject() == FactRef::Entity(function))
            .then(|| {
                assert!(!lexical.is_truncated());
                source(
                    envelope.evidence.source.as_ref().unwrap(),
                    fixture,
                    info.parameters,
                );
                lexical.text().to_owned()
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        signatures.len(),
        1,
        "one existing exact Function-owned parameter signature"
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
fn whole_original_named_function_returns_keep_written_properties_under_functions() {
    assert_eq!(ORIGINALS.len(), 3);
    assert_eq!(
        ORIGINALS.iter().map(|info| info.bytes.len()).sum::<usize>(),
        14_870
    );
    let mut frames = Vec::new();
    let mut functions = BTreeSet::new();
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
        let declarations = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.function.declaration"
                    && fact.span() == span(&fixture, info.full)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            declarations.len(),
            1,
            "one actual full named Function declaration"
        );
        let declaration = declarations[0];
        let scopes = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Scope
                    && fact.syntax_kind().as_str() == "typescript.function.scope"
                    && fact.span() == span(&fixture, info.full)
                    && Some(fact.local_id()) == declaration.parent()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            scopes.len(),
            1,
            "the Function's existing same-span lexical scope stays outside its declaration"
        );
        let native_module = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == scopes[0].parent())
            .unwrap();
        assert_eq!(native_module.kind(), SyntaxFactKind::Module);
        assert_eq!(native_module.span(), fixture.source.span());
        let names = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str() == "typescript.identifier.definition"
                    && fact.span() == span(&fixture, info.name_span)
                    && fact.parent() == Some(declaration.local_id())
            })
            .collect::<Vec<_>>();
        assert_eq!(names.len(), 1, "actual written Function own Definition");
        let (site, function) = definition(
            &fixture,
            &output,
            info.name,
            EntityKind::Function,
            info.name_span,
            info.full,
        );
        assert_eq!(site.syntax_kind, "typescript.identifier.definition");
        owned(&fixture, &output, site, function, modules[0].id, info.full);
        let signatures = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Signature
                    && fact.syntax_kind().as_str() == "typescript.parameters.signature"
                    && fact.span() == span(&fixture, info.parameters)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            signatures.len(),
            1,
            "one native authored formal_parameters signature"
        );
        let mut next = signatures[0].parent();
        let mut ancestors = BTreeSet::new();
        while let Some(id) = next {
            assert!(ancestors.insert(id));
            assert!(ancestors.len() <= MAX_SYNTAX_DEPTH);
            next = parsed
                .facts()
                .iter()
                .find(|fact| fact.local_id() == id)
                .unwrap()
                .parent();
        }
        assert!(
            ancestors.contains(&declaration.local_id()),
            "the exact parameter signature belongs to this Function declaration"
        );
        own_signature(&fixture, &output, function.id, info);
        assert!(
            functions.insert(function.id),
            "all three actual Functions keep distinct identities"
        );
        frames.push((info, fixture, parsed, output));
    }
    // Every real Function, own Definition, container and signature precedes a missing Field.
    assert_eq!(functions.len(), 3);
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
        let native_function = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.function.declaration"
                    && fact.span() == span(fixture, info.full)
            })
            .collect::<Vec<_>>();
        assert_eq!(native_function.len(), 1);
        for expected in info.properties {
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
                "each actual Function/name pair owns a distinct Field"
            );
            assert!(
                definitions.insert(site.id),
                "each authored property has its own Definition FactId"
            );
            let declarations = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.field.declaration"
                        && fact.span() == span(fixture, expected.full)
                        && fact.parent() == Some(native_function[0].local_id())
                })
                .collect::<Vec<_>>();
            assert_eq!(
                declarations.len(),
                1,
                "Field retains the exact actual native Function parent"
            );
            let names = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == site.syntax_kind
                        && fact.span() == span(fixture, expected.name_span)
                        && fact.parent() == Some(declarations[0].local_id())
                })
                .collect::<Vec<_>>();
            assert_eq!(
                names.len(),
                1,
                "written Field name joins its actual native Declaration"
            );
        }
        assert_eq!(
            output
                .document()
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Field
                    && entity.container == Some(ContainerRef::Entity(function.id)))
                .count(),
            info.properties.len()
        );
    }
    assert_eq!(fields.len(), 8);
    assert_eq!(definitions.len(), 8);
    assert!(fields.is_disjoint(&functions));
}

struct WrittenReturnField<'a> {
    function_name: &'a str,
    function_text: &'a str,
    parameters: &'a str,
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
    let signatures = output
        .document()
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            (lexical.kind() == LexicalEvidenceKind::Signature
                && lexical.subject() == FactRef::Entity(function.id))
            .then(|| {
                assert!(!lexical.is_truncated());
                source(
                    envelope.evidence.source.as_ref().unwrap(),
                    fixture,
                    parameters,
                );
                lexical.text().to_owned()
            })
        })
        .collect::<Vec<_>>();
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
                && fact.syntax_kind().as_str() == "typescript.function.declaration"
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

#[test]
fn function_return_fields_keep_actual_named_owners_and_bindings() {
    let first = "function build(seed: number): { readonly valid?: boolean; other: string } { const valid = seed > 0; return { valid, other: 'one' }; }";
    let second = "function nested(seed: string): { valid: string } { return { valid: seed }; }";
    let kept = "declare let legacy: { oldVariable: string };
interface Kept { box: { oldInterface: boolean } }
class KeptClass { box!: { oldClass: boolean } }
type KeptAlias = { box: { oldAlias: boolean } };";
    for path in ["src/named-return-fields.ts", "src/named-return-fields.tsx"] {
        let selected = control_case(path);
        let suffix = if path.ends_with(".tsx") {
            "const view = <div />;"
        } else {
            ""
        };
        let text = format!(
            "// \u{394}\u{1f642}
export {first}
{{ {second} }}
{kept}
{suffix}
"
        );
        let tree = control_tree(&text, path.ends_with(".tsx"));
        assert!(!tree.root_node().has_error());
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let expected = [
            WrittenReturnField {
                function_name: "build",
                function_text: first,
                parameters: "(seed: number)",
                name: "valid",
                property_text: "readonly valid?: boolean",
            },
            WrittenReturnField {
                function_name: "build",
                function_text: first,
                parameters: "(seed: number)",
                name: "other",
                property_text: "other: string",
            },
            WrittenReturnField {
                function_name: "nested",
                function_text: second,
                parameters: "(seed: string)",
                name: "valid",
                property_text: "valid: string",
            },
        ];
        let mut ids = Vec::new();
        let mut owners = BTreeSet::new();
        for field in &expected {
            let id = control_field(&fixture, &parsed, &output, &text, field, false);
            assert!(!ids.contains(&id));
            ids.push(id);
            let full = written_range(&text, field.function_text);
            let start = full.0 + field.function_text.find(field.function_name).unwrap();
            let (_, function) = definition(
                &fixture,
                &output,
                field.function_name,
                EntityKind::Function,
                (start, start + field.function_name.len()),
                full,
            );
            owners.insert(function.id);
            let native = node(&tree, full, "function_declaration");
            let property = node(
                &tree,
                scoped_range(&text, field.function_text, field.property_text),
                "property_signature",
            );
            let object = property.parent().unwrap();
            assert_eq!(object.kind(), "object_type");
            let annotation = object.parent().unwrap();
            assert_eq!(annotation.kind(), "type_annotation");
            assert_eq!(annotation.parent(), Some(native));
            assert_eq!(native.child_by_field_name("return_type"), Some(annotation));
            let range = (object.start_byte(), object.end_byte());
            assert!(
                !parsed
                    .facts()
                    .iter()
                    .any(|fact| fact.kind() == SyntaxFactKind::Scope
                        && fact.span() == span(&fixture, range))
            );
            assert!(!output.document().entities.iter().any(|entity| {
                entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span() == span(&fixture, range))
            }));
        }
        assert_eq!(owners.len(), 2);
        let local_full = scoped_range(&text, first, "valid = seed > 0");
        let (site, local) = definition(
            &fixture,
            &output,
            "valid",
            EntityKind::Variable,
            (local_full.0, local_full.0 + 5),
            local_full,
        );
        assert_eq!(site.syntax_kind, "typescript.identifier.definition");
        let function_full = written_range(&text, first);
        let start = function_full.0 + first.find("build").unwrap();
        let (_, build) = definition(
            &fixture,
            &output,
            "build",
            EntityKind::Function,
            (start, start + 5),
            function_full,
        );
        owned(&fixture, &output, site, local, build.id, local_full);
        assert!(
            !ids.contains(&local.id),
            "local valid binding is distinct from return-type valid Field"
        );
        let legacy = "legacy: { oldVariable: string }";
        let full = written_range(&text, legacy);
        let (_, variable) = definition(
            &fixture,
            &output,
            "legacy",
            EntityKind::Variable,
            (full.0, full.0 + 6),
            full,
        );
        let full = written_range(&text, "oldVariable: string");
        let (site, field) = definition(
            &fixture,
            &output,
            "oldVariable",
            EntityKind::Field,
            (full.0, full.0 + 11),
            full,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.variable_field.property_identifier.definition"
        );
        owned(&fixture, &output, site, field, variable.id, full);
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
                "KeptClass",
                EntityKind::Class,
                "class KeptClass { box!: { oldClass: boolean } }",
                "box!: { oldClass: boolean }",
                "oldClass",
                "oldClass: boolean",
                "typescript.class_field.property_identifier.definition",
                "typescript.property_identifier.definition",
            ),
            (
                "KeptAlias",
                EntityKind::TypeAlias,
                "type KeptAlias = { box: { oldAlias: boolean } };",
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
        let changed_first = first
            .replace("other: string", "other: number")
            .replace("other: 'one'", "other: 2")
            .replace("seed > 0", "seed >= 1");
        let changed = format!(
            "// prefix
{}",
            text.replacen(first, &changed_first, 1)
        );
        let next = Fixture::new(selected, changed.as_bytes());
        let (parsed, output) = control_frame(&next, selected);
        for (i, field) in expected.iter().enumerate() {
            let current = WrittenReturnField {
                function_text: if field.function_text == first {
                    &changed_first
                } else {
                    second
                },
                property_text: if i == 1 {
                    "other: number"
                } else {
                    field.property_text
                },
                ..*field
            };
            assert_eq!(
                control_field(&next, &parsed, &output, &changed, &current, false),
                ids[i],
                "body/prefix/type edits preserve real Function/signature/Field identity"
            );
        }
    }
}

fn refused_return_annotations() {
    // Written operator operands retain the exact named Function owner.
    for (function_name, function_text) in [
        (
            "unionOwner",
            "function unionOwner(): { member: string } | null { return null; }",
        ),
        (
            "intersectionOwner",
            "function intersectionOwner(): Other & { member: string } { return {} as any; }",
        ),
    ] {
        let text = format!("type Other = unknown;\n{function_text}\n");
        let selected = control_case("src/operator-return-compatibility.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenReturnField {
                function_name,
                function_text,
                parameters: "()",
                name: "member",
                property_text: "member: string",
            },
            false,
        );
    }
    for wrapped in [
        "function wrong(): ({ hidden: string } | null) { return null; }",
        "function wrong(): ({ hidden: string } & Other) { return {} as any; }",
    ] {
        let tree = control_tree(wrapped, false);
        assert!(!tree.root_node().has_error());
        let property = node(
            &tree,
            written_range(wrapped, "hidden: string"),
            "property_signature",
        );
        let object = property.parent().unwrap();
        assert_eq!(object.kind(), "object_type");
        let operator = object.parent().unwrap();
        assert!(matches!(
            operator.kind(),
            "union_type" | "intersection_type"
        ));
        let parenthesized = operator.parent().unwrap();
        assert_eq!(parenthesized.kind(), "parenthesized_type");
        let annotation = parenthesized.parent().unwrap();
        assert_eq!(annotation.kind(), "type_annotation");
        let function = annotation.parent().unwrap();
        assert_eq!(
            function.child_by_field_name("return_type"),
            Some(annotation)
        );
    }
    // A direct Parameter annotation retains that Parameter, not the surrounding Function.
    {
        let text = "function wrong(arg: { hidden: string }): void {}";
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
        let wrapped = "function wrong(arg: { hidden: string }[]): void {}";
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
    let healthy = "function healthy(): { retained: boolean } { return { retained: true }; }";
    for (refused, recovery, opaque_members) in [
        (
            "function wrong(): Array<{ hidden: string }> { return []; }",
            false,
            1,
        ),
        (
            "function wrong(): ({ hidden: string }) { return { hidden: 'x' }; }",
            false,
            0,
        ),
        (
            "function wrong(): { hidden: string }[] { return []; }",
            false,
            1,
        ),
        (
            "function wrong(): ({ hidden: string } | null) { return null; }",
            false,
            0,
        ),
        (
            "function wrong(): ({ hidden: string } & Other) { return {} as any; }",
            false,
            0,
        ),
        (
            "function wrong(): [{ hidden: string }] { return [] as any; }",
            false,
            1,
        ),
        (
            "function wrong(): { deeper: { hidden: string } } { return {} as any; }",
            false,
            1,
        ),
        (
            "function wrong(arg: { hidden: string }[]): void {}",
            false,
            1,
        ),
        (
            "const wrong = (): { hidden: string } => ({ hidden: 'x' });",
            false,
            1,
        ),
        (
            "const wrong = function named(): { hidden: string } { return { hidden: 'x' }; };",
            false,
            1,
        ),
        (
            "function* wrong(): { hidden: string } { yield 'x'; return {} as any; }",
            false,
            1,
        ),
        (
            "class Wrong { wrong(): { hidden: string } { return { hidden: 'x' }; } }",
            false,
            1,
        ),
        ("const wrong = { hidden: 'initializer' };", false, 0),
        (
            "declare const key: unique symbol; function wrong(): { [key]: string; 'hidden': string } { return {} as any; }",
            false,
            0,
        ),
        (
            "function wrong(): { hidden: ; } { return {} as any; }",
            true,
            0,
        ),
    ] {
        let text = format!(
            "{healthy}
{refused}
"
        );
        let tree = control_tree(&text, false);
        assert_eq!(tree.root_node().has_error(), recovery, "{refused}");
        if !recovery && refused.contains("hidden: string") {
            let property = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            let body = property.parent().unwrap();
            assert_eq!(body.kind(), "object_type");
            let exact = body.parent().is_some_and(|annotation| {
                annotation.kind() == "type_annotation"
                    && annotation.parent().is_some_and(|function| {
                        function.kind() == "function_declaration"
                            && function.child_by_field_name("return_type") == Some(annotation)
                            && function
                                .child_by_field_name("name")
                                .is_some_and(|name| name.kind() == "identifier")
                            && function
                                .child_by_field_name("body")
                                .is_some_and(|body| body.kind() == "statement_block")
                    })
            });
            assert!(
                !exact,
                "unsupported shape lacks the exact named Function return-type chain"
            );
        }
        let selected = control_case("src/refused-function-return-fields.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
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
    for (refused, escaped) in [
        (
            "function wrong(): { hidden: string; hidden: number; unique: boolean } { return {} as any; }",
            false,
        ),
        (
            r"function wrong(): { foo: string; f\u006fo: number; unrelated: boolean } { return {} as any; }",
            true,
        ),
    ] {
        let text = format!(
            "{healthy}
{refused}
"
        );
        let tree = control_tree(&text, false);
        assert!(!tree.root_node().has_error());
        let selected = control_case("src/ambiguous-function-return-fields.ts");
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
            &WrittenReturnField {
                function_name: "healthy",
                function_text: healthy,
                parameters: "()",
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
                &WrittenReturnField {
                    function_name: "wrong",
                    function_text: refused,
                    parameters: "()",
                    name: "unique",
                    property_text: "unique: boolean",
                },
                false,
            );
        }
    }
    let written = "declare function wrong(): { hidden: string };";
    let text = format!("{healthy}\n{written}\n");
    let tree = control_tree(&text, false);
    assert!(!tree.root_node().has_error());
    let property_range = written_range(&text, "hidden: string");
    let property = node(&tree, property_range, "property_signature");
    let object = property.parent().unwrap();
    assert_eq!(object.kind(), "object_type");
    let annotation = object.parent().unwrap();
    assert_eq!(annotation.kind(), "type_annotation");
    let signature = annotation.parent().unwrap();
    assert_eq!(signature.kind(), "function_signature");
    assert_eq!(
        signature.child_by_field_name("return_type"),
        Some(annotation)
    );
    assert!(signature.child_by_field_name("body").is_none());
    let name = signature.child_by_field_name("name").unwrap();
    assert_eq!(name.kind(), "identifier");
    assert_eq!(&text[name.byte_range()], "wrong");
    let signature_range = (signature.start_byte(), signature.end_byte());
    let selected = control_case("src/supported-signature-return-field.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    let (site, function) = definition(
        &fixture,
        &output,
        "wrong",
        EntityKind::Function,
        (name.start_byte(), name.end_byte()),
        signature_range,
    );
    assert_eq!(site.syntax_kind, "typescript.identifier.definition");
    let Some(ContainerRef::Entity(parent)) = function.container else {
        panic!("actual signature Function container")
    };
    owned(&fixture, &output, site, function, parent, signature_range);
    let (site, field) = definition(
        &fixture,
        &output,
        "hidden",
        EntityKind::Field,
        (property_range.0, property_range.0 + "hidden".len()),
        property_range,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.function_return_field.property_identifier.definition"
    );
    owned(&fixture, &output, site, field, function.id, property_range);
    let signatures = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.function_signature.declaration"
                && fact.span() == span(&fixture, signature_range)
        })
        .collect::<Vec<_>>();
    assert_eq!(signatures.len(), 1);
    let fields = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(&fixture, property_range)
                && fact.parent() == Some(signatures[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        fields.len(),
        1,
        "newly supported signature Field retains its exact native parent"
    );
}

#[test]
fn function_return_fields_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxFact, SyntaxKindLabel, testkit::MockParseProvider};
    refused_return_annotations();
    let owner = "function owner(): { inside: string } { return { inside: 'x' }; }";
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
        let object_ids =
            super::typescript_object_fields::assert_source_object_bundles(refused.document());
        let inside_fields = refused
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside")
            .collect::<Vec<_>>();
        assert_eq!(
            inside_fields
                .iter()
                .filter(|entity| object_ids.contains(&entity.id))
                .count(),
            1,
            "{mode}: the written return object retains its own Field"
        );
        assert!(
            !inside_fields
                .iter()
                .any(|entity| !object_ids.contains(&entity.id)),
            "{mode}: absent actual Function cannot donate its Module or scope"
        );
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
            },
            false,
        );
    }
}

#[test]
fn function_return_fields_rebind_encoded_sources_at_exact_quota() {
    let function = "function encoded(seed: string): { readonly \u{3bb}?: string; other: number } { return { other: 1 }; }";
    let text = format!("// \u{394}\u{1f642}\r\n{function}\r\n");
    let expected = WrittenReturnField {
        function_name: "encoded",
        function_text: function,
        parameters: "(seed: string)",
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
