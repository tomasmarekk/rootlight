//! A bodyless named return keeps its actual Function signature owner.
//! Existing owner, signature, legacy Fields and calls precede the missing-field probe.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind, OccurrenceRecord};
use std::{
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

const BYTES: &[u8] =
    include_bytes!("../fixtures/typescript_variable_type_properties/test/e2e/svg.spec.ts");
const FUNCTION: (usize, usize) = (154, 264);
const FUNCTION_NAME: (usize, usize) = (163, 175);
const PARAMETERS: (usize, usize) = (175, 232);

struct Property {
    name: &'static str,
    name_span: (usize, usize),
    full: (usize, usize),
    text: &'static str,
}
const PROPERTIES: &[Property] = &[
    Property {
        name: "x",
        name_span: (239, 240),
        full: (239, 248),
        text: "x: number",
    },
    Property {
        name: "y",
        name_span: (252, 253),
        full: (252, 261),
        text: "y: number",
    },
];
struct WrittenCall {
    name_span: (usize, usize),
    full: (usize, usize),
}
const CALLS: &[WrittenCall] = &[
    WrittenCall {
        name_span: (632, 644),
        full: (632, 666),
    },
    WrittenCall {
        name_span: (1163, 1175),
        full: (1163, 1203),
    },
];

fn case() -> LanguageCase {
    LanguageCase {
        path: "test/e2e/svg.spec.ts",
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

fn direct_tree() -> Tree {
    assert_eq!(BYTES.len(), 4312);
    assert_eq!(
        BYTES.windows(2).filter(|pair| *pair == b"\r\n").count(),
        151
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

fn geometry() {
    let tree = direct_tree();
    let function = node(&tree, FUNCTION, "function_signature");
    let ambient = node(&tree, (146, 264), "ambient_declaration");
    assert_eq!(function.parent(), Some(ambient));
    assert_eq!(ambient.parent(), Some(tree.root_node()));
    let name = node(&tree, FUNCTION_NAME, "identifier");
    let parameters = node(&tree, PARAMETERS, "formal_parameters");
    let annotation = node(&tree, (232, 264), "type_annotation");
    let object = node(&tree, (234, 264), "object_type");
    assert_eq!(&BYTES[FUNCTION_NAME.0..FUNCTION_NAME.1], b"valueToPoint");
    assert_eq!(function.child_by_field_name("name"), Some(name));
    assert_eq!(function.child_by_field_name("parameters"), Some(parameters));
    assert_eq!(
        function.child_by_field_name("return_type"),
        Some(annotation)
    );
    assert!(function.child_by_field_name("body").is_none());
    assert_eq!(annotation.named_child_count(), 1);
    assert_eq!(annotation.named_child(0), Some(object));
    assert_eq!(name.parent(), Some(function));
    assert_eq!(parameters.parent(), Some(function));
    assert_eq!(annotation.parent(), Some(function));
    assert_eq!(object.parent(), Some(annotation));
    assert_eq!(object.child(0).unwrap().kind(), "{");
    let last = u32::try_from(object.child_count().checked_sub(1).unwrap()).unwrap();
    assert_eq!(object.child(last).unwrap().kind(), "}");
    for expected in PROPERTIES {
        let property = node(&tree, expected.full, "property_signature");
        let name = node(&tree, expected.name_span, "property_identifier");
        assert_eq!(property.parent(), Some(object));
        assert_eq!(property.child_by_field_name("name"), Some(name));
        assert_eq!(&BYTES[name.byte_range()], expected.name.as_bytes());
        assert_eq!(&BYTES[property.byte_range()], expected.text.as_bytes());
    }
    for expected in CALLS {
        let call = node(&tree, expected.full, "call_expression");
        let name = node(&tree, expected.name_span, "identifier");
        assert_eq!(call.child_by_field_name("function"), Some(name));
        assert_eq!(name.parent(), Some(call));
        assert_eq!(&BYTES[name.byte_range()], b"valueToPoint");
    }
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
    let file = &output.document().files[0];
    assert_eq!(file.path, case().path);
    assert_eq!(file.content_hash, fixture.source.content_hash());
    assert_eq!(file.evidence.source.as_ref(), Some(&fixture.source));
    (parsed, output)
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

fn own_signature(fixture: &Fixture, output: &AnalysisOutput, function: SymbolId) {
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
                    PARAMETERS,
                );
                lexical.text().to_owned()
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        signatures.len(),
        1,
        "one exact Function-owned formal parameter signature"
    );
    assert_eq!(signatures[0].as_bytes(), &BYTES[PARAMETERS.0..PARAMETERS.1]);
    assert!(
        !output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "signature-capture-unavailable"
                && gap.source.span() == span(fixture, FUNCTION))
    );
}

#[test]
fn whole_original_ambient_return_keeps_written_properties_under_function() {
    geometry();
    let fixture = Fixture::new(case(), BYTES);
    let (parsed, output) = frame(&fixture);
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
    let declaration = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.function_signature.declaration",
        FUNCTION,
    );
    let scope = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Scope,
        "typescript.function_signature.scope",
        FUNCTION,
    );
    assert_eq!(declaration.parent(), Some(scope.local_id()));
    let native_module = parsed
        .facts()
        .iter()
        .find(|fact| Some(fact.local_id()) == scope.parent())
        .unwrap();
    assert_eq!(native_module.kind(), SyntaxFactKind::Module);
    assert_eq!(native_module.span(), fixture.source.span());
    let name = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Occurrence,
        "typescript.identifier.definition",
        FUNCTION_NAME,
    );
    assert_eq!(name.parent(), Some(declaration.local_id()));
    let (site, function) = definition(
        &fixture,
        &output,
        "valueToPoint",
        EntityKind::Function,
        FUNCTION_NAME,
        FUNCTION,
    );
    assert_eq!(site.syntax_kind, "typescript.identifier.definition");
    owned(&fixture, &output, site, function, modules[0].id, FUNCTION);
    let signature = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Signature,
        "typescript.parameters.signature",
        PARAMETERS,
    );
    assert_eq!(signature.parent(), Some(declaration.local_id()));
    own_signature(&fixture, &output, function.id);

    let (variable_site, variable) = definition(
        &fixture,
        &output,
        "globalStats",
        EntityKind::Variable,
        (89, 100),
        (89, 142),
    );
    assert_eq!(
        variable_site.syntax_kind,
        "typescript.identifier.definition"
    );
    owned(
        &fixture,
        &output,
        variable_site,
        variable,
        modules[0].id,
        (89, 142),
    );
    assert_ne!(function.id, variable.id);
    let variable_decl = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.variable.declaration",
        (89, 142),
    );
    let variable_name = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Occurrence,
        "typescript.identifier.definition",
        (89, 100),
    );
    assert_eq!(variable_name.parent(), Some(variable_decl.local_id()));
    let mut fields = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    for (name, name_span, full) in [
        ("label", (107, 112), (107, 120)),
        ("value", (124, 129), (124, 137)),
    ] {
        let (site, field) = definition(&fixture, &output, name, EntityKind::Field, name_span, full);
        assert_eq!(
            site.syntax_kind,
            "typescript.variable_field.property_identifier.definition"
        );
        owned(&fixture, &output, site, field, variable.id, full);
        assert!(fields.insert(field.id));
        assert!(definitions.insert(site.id));
        let field_decl = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            full,
        );
        assert_eq!(field_decl.parent(), Some(variable_decl.local_id()));
        let field_name = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            name_span,
        );
        assert_eq!(field_name.parent(), Some(field_decl.local_id()));
    }
    let written_calls = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.syntactic_text_hash == content_hash(b"valueToPoint")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        written_calls.len(),
        2,
        "both actual valueToPoint calls remain present"
    );
    for expected in CALLS {
        let matching = written_calls
            .iter()
            .filter(|site| site.source.span() == span(&fixture, expected.name_span))
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1);
        let site = matching[0];
        source(&site.source, &fixture, expected.name_span);
        let call = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            expected.name_span,
        );
        assert_eq!(call.span(), span(&fixture, expected.name_span));
    }

    // The real Function, legacy Fields and written calls precede the new Field assertions.
    assert_eq!(PROPERTIES.len(), 2);
    for expected in PROPERTIES {
        let (site, field) = definition(
            &fixture,
            &output,
            expected.name,
            EntityKind::Field,
            expected.name_span,
            expected.full,
        );
        owned(&fixture, &output, site, field, function.id, expected.full);
        assert!(
            fields.insert(field.id),
            "each source owner/name has a distinct Field"
        );
        assert!(
            definitions.insert(site.id),
            "each written property has a distinct Definition FactId"
        );
        let field_decl = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            expected.full,
        );
        assert_eq!(field_decl.parent(), Some(declaration.local_id()));
        let field_name = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            expected.name_span,
        );
        assert_eq!(field_name.parent(), Some(field_decl.local_id()));
    }
    assert_eq!(fields.len(), 4);
    assert_eq!(definitions.len(), 4);
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field
                && entity.container == Some(ContainerRef::Entity(function.id)))
            .count(),
        2
    );
}

struct WrittenReturnField<'a> {
    function_name: &'a str,
    function_text: &'a str,
    parameters: &'a str,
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
                && fact.syntax_kind().as_str() == "typescript.function_signature.declaration"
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
fn ambient_return_fields_keep_actual_signature_owners_and_bindings() {
    let first = "function alpha(seed: number): { readonly shared?: boolean; other: string }";
    let second = "function beta(seed: string): { shared: string }";
    let overload_number = "function choose(seed: number): { shared: number }";
    let overload_string = "function choose(seed: string): { shared: string }";
    for path in [
        "src/ambient-return-fields.ts",
        "src/ambient-return-fields.tsx",
    ] {
        let jsx = if path.ends_with(".tsx") {
            "const view = <div />;"
        } else {
            ""
        };
        let text = format!(
            "export declare {first}\ndeclare {second}\ndeclare {overload_number}\ndeclare {overload_string}\nconst shared = 'outer'; function invoke() {{ const local = shared; return alpha(1); }}\n{jsx}\n"
        );
        let tree = control_tree(&text, path.ends_with(".tsx"));
        assert!(!tree.root_node().has_error());
        let selected = control_case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let mut fields = BTreeSet::new();
        for (name, function, parameters, property) in [
            (
                "alpha",
                first,
                "(seed: number)",
                "readonly shared?: boolean",
            ),
            ("beta", second, "(seed: string)", "shared: string"),
            (
                "choose",
                overload_number,
                "(seed: number)",
                "shared: number",
            ),
            (
                "choose",
                overload_string,
                "(seed: string)",
                "shared: string",
            ),
        ] {
            let signature = node(&tree, written_range(&text, function), "function_signature");
            assert!(signature.child_by_field_name("body").is_none());
            assert!(fields.insert(control_field(
                &fixture,
                &parsed,
                &output,
                &text,
                &WrittenReturnField {
                    function_name: name,
                    function_text: function,
                    parameters,
                    name: "shared",
                    property_text: property
                },
                false
            )));
        }
        assert_eq!(
            fields.len(),
            4,
            "two overload signatures and different names retain actual distinct owners"
        );
        let property = "readonly shared?: boolean";
        let first_field = control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenReturnField {
                function_name: "alpha",
                function_text: first,
                parameters: "(seed: number)",
                name: "shared",
                property_text: property,
            },
            false,
        );
        let outer = written_range(&text, "shared = 'outer'");
        let (outer_site, outer_variable) = definition(
            &fixture,
            &output,
            "shared",
            EntityKind::Variable,
            (outer.0, outer.0 + "shared".len()),
            outer,
        );
        assert_eq!(outer_site.syntax_kind, "typescript.identifier.definition");
        assert!(!fields.contains(&outer_variable.id));
        let call = written_range(&text, "alpha(1)");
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
        for site in output.document().occurrences.iter().filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.syntactic_text_hash == content_hash(b"shared")
        }) {
            assert!(
                !matches!(site.target, OccurrenceTarget::Resolved { symbol } if fields.contains(&symbol))
            );
        }
        let changed = format!(
            "// prefix edit\n{}",
            text.replace(property, "readonly shared?: string")
        );
        let changed_fixture = Fixture::new(selected, changed.as_bytes());
        let (changed_parsed, changed_output) = control_frame(&changed_fixture, selected);
        let changed_first = first.replace(property, "readonly shared?: string");
        assert_eq!(
            control_field(
                &changed_fixture,
                &changed_parsed,
                &changed_output,
                &changed,
                &WrittenReturnField {
                    function_name: "alpha",
                    function_text: &changed_first,
                    parameters: "(seed: number)",
                    name: "shared",
                    property_text: "readonly shared?: string"
                },
                false
            ),
            first_field
        );
    }
}

fn refused_signature_return_annotations() {
    // Written operator operands retain the exact named Function owner.
    for (function_name, function_text) in [
        (
            "unionOwner",
            "function unionOwner(): { member: string } | null",
        ),
        (
            "intersectionOwner",
            "function intersectionOwner(): Other & { member: string }",
        ),
    ] {
        let text = format!("type Other = unknown;\ndeclare {function_text}\n");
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
        "declare function wrong(): ({ hidden: string } | null);",
        "declare function wrong(): (Base & { hidden: string });",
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
    // A direct Alias function-type return retains that Alias rather than a Function.
    {
        let text = "type Returned = () => { member: string };";
        let selected = control_case("src/direct-alias-function-return-compatibility.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        let full = (0, text.len());
        let name = written_range(text, "Returned");
        let (site, alias) = definition(
            &fixture,
            &output,
            "Returned",
            EntityKind::TypeAlias,
            name,
            full,
        );
        assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
        let Some(ContainerRef::Entity(module)) = alias.container else {
            panic!("actual Alias Module")
        };
        owned(&fixture, &output, site, alias, module, full);
        let declaration = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.type_alias.declaration",
            full,
        );
        let value = written_range(text, "() => { member: string }");
        let scope = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Scope,
            "typescript.lambda.scope",
            value,
        );
        assert_eq!(scope.parent(), Some(declaration.local_id()));
        let field_full = written_range(text, "member: string");
        let field_name = (field_full.0, field_full.0 + 6);
        let (site, field) = definition(
            &fixture,
            &output,
            "member",
            EntityKind::Field,
            field_name,
            field_full,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.type_alias.property_identifier.definition"
        );
        owned(&fixture, &output, site, field, alias.id, field_full);
        let child = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            field_full,
        );
        assert_eq!(child.parent(), Some(scope.local_id()));
        let native_name = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Occurrence,
            &site.syntax_kind,
            field_name,
        );
        assert_eq!(native_name.parent(), Some(child.local_id()));
        let tree = control_tree(text, false);
        let native_alias = node(&tree, full, "type_alias_declaration");
        let native_value = node(&tree, value, "function_type");
        assert_eq!(
            native_alias.child_by_field_name("value"),
            Some(native_value)
        );
    }
    // A direct Parameter annotation retains that Parameter, not the surrounding Function.
    {
        let text = "declare function wrong(arg: { hidden: string }): void;";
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
            "typescript.function_signature.declaration",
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
        let wrapped = "declare function wrong(arg: { hidden: string }[]): void;";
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
    let healthy = "function healthy(): { retained: boolean }";
    for (refused, recovery, opaque_members) in [
        ("declare function wrong(): { hidden: string }[];", false, 1),
        (
            "declare function wrong(): Array<{ hidden: string }>;",
            false,
            1,
        ),
        (
            "declare function wrong(): ({ hidden: string } | null);",
            false,
            0,
        ),
        (
            "declare function wrong(): (Base & { hidden: string });",
            false,
            0,
        ),
        ("declare function wrong(): [{ hidden: string }];", false, 1),
        (
            "declare function wrong(arg: { hidden: string }[]): void;",
            false,
            1,
        ),
        ("type Wrong = () => ({ hidden: string });", false, 0),
        ("interface Wrong { method(): { hidden: string } }", false, 1),
        (
            "declare function wrong(): { deeper: { hidden: string } };",
            false,
            1,
        ),
        (
            "declare function wrong(): { hidden: string; hidden: number };",
            false,
            0,
        ),
        (
            "declare function wrong(): { hidden: string; h\\u0069dden: number };",
            false,
            0,
        ),
        (
            "declare const key: unique symbol; declare function wrong(): { [key]: string; 'hidden': string };",
            false,
            0,
        ),
        ("declare function wrong(): { hidden: ; };", true, 0),
    ] {
        let text = format!("declare {healthy}\n{refused}\n");
        let tree = control_tree(&text, false);
        assert_eq!(tree.root_node().has_error(), recovery, "{refused}");
        if !recovery && refused.contains("hidden: string") {
            let property = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            assert_eq!(property.parent().unwrap().kind(), "object_type");
        }
        let selected = control_case("src/refused-signature-return-fields.ts");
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
    }
}

#[test]
fn ambient_return_fields_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxFact, SyntaxKindLabel, testkit::MockParseProvider};
    refused_signature_return_annotations();
    let owner = "function owner(): { inside: string }";
    let healthy = "function healthy(): { retained: boolean }";
    let text = format!(
        "declare {owner}
declare {healthy}
"
    );
    let selected = control_case("src/retained-signature-return-owner.ts");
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
    let owner_name = scoped_range(&text, owner, "owner");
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
                    .is_some_and(|at| at.span() == span(&fixture, written_range(&text, owner)))
            }));
        }
        if mode == "wrong-label" {
            let (site, _) = definition(
                &fixture,
                &refused,
                "owner",
                EntityKind::Function,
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
fn ambient_return_fields_rebind_encoded_sources_at_exact_quota() {
    let function = "function encoded(seed: string): { readonly \u{3bb}?: string; other: number }";
    let text = format!("// \u{394}\u{1f642}\r\ndeclare {function}\r\n");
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
        let selected = control_case("src/encoded-signature-return-fields.ts");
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
