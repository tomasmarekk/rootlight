//! Source-written object-type properties retain their named TypeAlias owner.
//! The whole original first certifies native geometry and existing declarations.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, OccurrenceRecord};
use std::{
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

const ORIGINAL: &[u8] =
    include_bytes!("../fixtures/typescript_object_type_properties/codegen-index.ts.fixture");
const ALIAS: (usize, usize) = (1613, 1690);
const ALIAS_NAME: (usize, usize) = (1618, 1631);
const BODY: (usize, usize) = (1634, 1690);
const MEMBER: (usize, usize) = (1639, 1653);
const MEMBER_NAME: (usize, usize) = (1639, 1645);
const FUNCTION: (usize, usize) = (1701, 2126);
const FUNCTION_NAME: (usize, usize) = (1710, 1718);

fn case() -> LanguageCase {
    LanguageCase {
        path: "src/compiler/codegen/index.ts",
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
            &mut |offset, _| &ORIGINAL[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .expect("bounded independent native parse of the whole original");
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, ORIGINAL.len()));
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
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(fixture.source.content_hash(), content_hash(ORIGINAL));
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

#[test]
fn original_codegen_result_owns_its_written_object_type_property() {
    assert_eq!(ORIGINAL.len(), 19_302);
    assert_eq!(
        ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
        668
    );
    assert_eq!(&ORIGINAL[ALIAS_NAME.0..ALIAS_NAME.1], b"CodegenResult");
    assert_eq!(&ORIGINAL[MEMBER.0..MEMBER.1], b"render: string");
    assert_eq!(&ORIGINAL[MEMBER_NAME.0..MEMBER_NAME.1], b"render");
    assert_eq!(&ORIGINAL[FUNCTION_NAME.0..FUNCTION_NAME.1], b"generate");
    let tree = direct_tree();
    let alias = node(&tree, ALIAS, "type_alias_declaration");
    let alias_name = node(&tree, ALIAS_NAME, "type_identifier");
    let body = node(&tree, BODY, "object_type");
    let property = node(&tree, MEMBER, "property_signature");
    let property_name = node(&tree, MEMBER_NAME, "property_identifier");
    let function = node(&tree, FUNCTION, "function_declaration");
    let function_name = node(&tree, FUNCTION_NAME, "identifier");
    assert_eq!(alias.child_by_field_name("name"), Some(alias_name));
    assert_eq!(alias.child_by_field_name("value"), Some(body));
    assert_eq!(body.parent(), Some(alias));
    assert_eq!(property.parent(), Some(body));
    assert_eq!(property.child_by_field_name("name"), Some(property_name));
    assert_eq!(function.child_by_field_name("name"), Some(function_name));
    let first = body.child(0).unwrap();
    let last = body
        .child(u32::try_from(body.child_count().checked_sub(1).unwrap()).unwrap())
        .unwrap();
    assert_eq!(first.kind(), "{");
    assert_eq!(last.kind(), "}");
    assert!(!first.is_missing() && !last.is_missing());

    let fixture = Fixture::new(case(), ORIGINAL);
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
    assert_eq!(modules.len(), 1, "one exact whole-file Module");
    let module = modules[0].id;
    let alias_declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.type_alias.declaration"
                && fact.span() == span(&fixture, ALIAS)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        alias_declarations.len(),
        1,
        "existing exact native TypeAlias declaration"
    );
    let (alias_site, alias_entity) = definition(
        &fixture,
        &output,
        "CodegenResult",
        EntityKind::TypeAlias,
        ALIAS_NAME,
        ALIAS,
    );
    owned(&fixture, &output, alias_site, alias_entity, module, ALIAS);
    let (function_site, function_entity) = definition(
        &fixture,
        &output,
        "generate",
        EntityKind::Function,
        FUNCTION_NAME,
        FUNCTION,
    );
    owned(
        &fixture,
        &output,
        function_site,
        function_entity,
        module,
        FUNCTION,
    );

    let (field_site, field) = definition(
        &fixture,
        &output,
        "render",
        EntityKind::Field,
        MEMBER_NAME,
        MEMBER,
    );
    assert_eq!(
        field_site.syntax_kind,
        "typescript.type_alias.property_identifier.definition"
    );
    owned(
        &fixture,
        &output,
        field_site,
        field,
        alias_entity.id,
        MEMBER,
    );
}

fn control_case(path: &'static str) -> LanguageCase {
    LanguageCase { path, ..case() }
}

fn control_frame(
    fixture: &Fixture,
    selected: LanguageCase,
    encoding: EncodingId,
) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let budget = limits();
    let input = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(selected),
        encoding,
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        &budget,
    )
    .unwrap()
    .with_generated_status(false);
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
    assert_eq!(output.document().files.len(), 1);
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

fn control_tree(bytes: &[u8]) -> Tree {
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
        .unwrap();
    cancellation.check().unwrap();
    assert_eq!(
        (tree.root_node().start_byte(), tree.root_node().end_byte()),
        (0, bytes.len())
    );
    tree
}

fn written_range(text: &str, full: &str) -> (usize, usize) {
    assert_eq!(
        text.matches(full).count(),
        1,
        "unique authored control fragment"
    );
    let start = text.find(full).unwrap();
    (start, start + full.len())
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

#[expect(
    clippy::too_many_arguments,
    reason = "explicit fixture, owner and authored member geometry keep ownership assertions local"
)]
fn control_property(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    owner_name: &str,
    owner_text: &str,
    name: &str,
    property_text: &str,
    utf16: bool,
) -> SymbolId {
    let owner_full = written_range(text, owner_text);
    let owner_start = owner_full.0 + owner_text.find(owner_name).unwrap();
    let property_full = written_range(text, property_text);
    let name_start = property_full.0 + property_text.find(name).unwrap();
    let owner_full = physical_range(text, owner_full, utf16);
    let owner_name_range =
        physical_range(text, (owner_start, owner_start + owner_name.len()), utf16);
    let property_full = physical_range(text, property_full, utf16);
    let name_range = physical_range(text, (name_start, name_start + name.len()), utf16);
    let aliases = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.type_alias.declaration"
                && fact.span() == span(fixture, owner_full)
        })
        .collect::<Vec<_>>();
    assert_eq!(aliases.len(), 1, "one exact native alias declaration");
    let properties = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(fixture, property_full)
        })
        .collect::<Vec<_>>();
    assert_eq!(properties.len(), 1, "one exact native property declaration");
    assert_eq!(
        properties[0].parent(),
        Some(aliases[0].local_id()),
        "exact native alias Declaration parent"
    );
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str()
                    == "typescript.type_alias.property_identifier.definition"
                && fact.span() == span(fixture, name_range)
        })
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].parent(), Some(properties[0].local_id()));
    let (_, alias) = definition(
        fixture,
        output,
        owner_name,
        EntityKind::TypeAlias,
        owner_name_range,
        owner_full,
    );
    let (site, field) = definition(
        fixture,
        output,
        name,
        EntityKind::Field,
        name_range,
        property_full,
    );
    source(
        site.evidence.source.as_ref().unwrap(),
        fixture,
        property_full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.type_alias.property_identifier.definition"
    );
    owned(fixture, output, site, field, alias.id, property_full);
    field.id
}

#[test]
fn direct_ordinary_optional_generic_and_export_alias_fields_keep_exact_owners() {
    let outer = "type Outer<T> = { readonly value: T; optional?: Array<T>; callback: (input: T) => T; nested: { child: string } };";
    let other = "type Other = { separate: number; value: string };";
    let previous = "interface Previous { retained: string }";
    let text = format!("export {outer}\n{other}\n{previous}\n");
    let tree = control_tree(text.as_bytes());
    assert!(!tree.root_node().has_error());
    for (full, alias_text) in [
        ("readonly value: T", outer),
        ("optional?: Array<T>", outer),
        ("callback: (input: T) => T", outer),
        ("nested: { child: string }", outer),
        ("separate: number", other),
        ("value: string", other),
    ] {
        let property = node(&tree, written_range(&text, full), "property_signature");
        let alias = node(
            &tree,
            written_range(&text, alias_text),
            "type_alias_declaration",
        );
        let body = property.parent().unwrap();
        assert_eq!(body.kind(), "object_type");
        assert_eq!(body.parent(), Some(alias));
        assert_eq!(alias.child_by_field_name("value"), Some(body));
        assert_eq!(
            property.child_by_field_name("name").unwrap().kind(),
            "property_identifier"
        );
    }
    for path in ["src/type-properties.ts", "src/type-properties.tsx"] {
        let selected = control_case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
        for (name, full, owner, alias_text) in [
            ("value", "readonly value: T", "Outer", outer),
            ("optional", "optional?: Array<T>", "Outer", outer),
            ("callback", "callback: (input: T) => T", "Outer", outer),
            ("nested", "nested: { child: string }", "Outer", outer),
            ("separate", "separate: number", "Other", other),
            ("value", "value: string", "Other", other),
        ] {
            control_property(
                &fixture, &parsed, &output, &text, owner, alias_text, name, full, false,
            );
        }
        let previous_full = written_range(&text, previous);
        let previous_name = written_range(&text, "Previous");
        let (_, previous_owner) = definition(
            &fixture,
            &output,
            "Previous",
            EntityKind::Interface,
            previous_name,
            previous_full,
        );
        let (site, field) = definition(
            &fixture,
            &output,
            "retained",
            EntityKind::Field,
            written_range(&text, "retained"),
            written_range(&text, "retained: string"),
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.property_identifier.definition"
        );
        owned(
            &fixture,
            &output,
            site,
            field,
            previous_owner.id,
            written_range(&text, "retained: string"),
        );
        let nested_full = written_range(&text, "nested: { child: string }");
        let (site, nested) = definition(
            &fixture,
            &output,
            "nested",
            EntityKind::Field,
            (nested_full.0, nested_full.0 + "nested".len()),
            nested_full,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.type_alias.property_identifier.definition"
        );
        let child_full = written_range(&text, "child: string");
        let (site, child) = definition(
            &fixture,
            &output,
            "child",
            EntityKind::Field,
            written_range(&text, "child"),
            child_full,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.alias_field.property_identifier.definition"
        );
        source(site.evidence.source.as_ref().unwrap(), &fixture, child_full);
        owned(&fixture, &output, site, child, nested.id, child_full);
    }
}

#[test]
fn anonymous_wrapped_computed_and_malformed_properties_cannot_borrow_alias_owners() {
    let text = "const written: { present: string } = { present: 'value' };";
    let selected = control_case("src/written-variable-object.ts");
    let tree = control_tree(text.as_bytes());
    assert!(!tree.root_node().has_error());
    let variable_full = written_range(text, "written: { present: string } = { present: 'value' }");
    let variable_node = node(&tree, variable_full, "variable_declarator");
    let body = node(
        &tree,
        written_range(text, "{ present: string }"),
        "object_type",
    );
    let annotation = body.parent().unwrap();
    assert_eq!(annotation.kind(), "type_annotation");
    assert_eq!(annotation.parent(), Some(variable_node));
    assert_eq!(variable_node.child_by_field_name("type"), Some(annotation));
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    let (site, variable) = definition(
        &fixture,
        &output,
        "written",
        EntityKind::Variable,
        written_range(text, "written"),
        variable_full,
    );
    assert_eq!(site.syntax_kind, "typescript.identifier.definition");
    let Some(ContainerRef::Entity(parent)) = variable.container else {
        panic!("actual Variable container")
    };
    owned(&fixture, &output, site, variable, parent, variable_full);
    let full = written_range(text, "present: string");
    let (site, field) = definition(
        &fixture,
        &output,
        "present",
        EntityKind::Field,
        (full.0, full.0 + "present".len()),
        full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.variable_field.property_identifier.definition"
    );
    owned(&fixture, &output, site, field, variable.id, full);
    let parents = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.variable.declaration"
                && fact.span() == span(&fixture, variable_full)
        })
        .collect::<Vec<_>>();
    assert_eq!(parents.len(), 1);
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(&fixture, full)
                && fact.parent() == Some(parents[0].local_id()))
            .count(),
        1
    );
    let healthy = "type Healthy = { safe: number };";
    for (refused, property_text, expected_kind, recovery, opaque_members) in [
        (
            "const anonymous: Array<{ hidden: string }> = [];",
            "hidden: string",
            "property_signature",
            false,
            1,
        ),
        (
            "type Parenthesized = ({ hidden: string });",
            "hidden: string",
            "property_signature",
            false,
            0,
        ),
        (
            "type Argument = Array<{ hidden: string }>;",
            "hidden: string",
            "property_signature",
            false,
            1,
        ),
        (
            "type Nested = { wrapper: { deeper: { hidden: string } } };",
            "hidden: string",
            "property_signature",
            false,
            1,
        ),
        (
            "declare const key: unique symbol; type Computed = { [key]: string };",
            "[key]: string",
            "property_signature",
            false,
            0,
        ),
        (
            "type Quoted = { 'hidden': string };",
            "'hidden': string",
            "property_signature",
            false,
            0,
        ),
        (
            "type Methods = { hidden(): void };",
            "hidden(): void",
            "method_signature",
            false,
            0,
        ),
        ("type Broken = { hidden: ; };", "hidden:", "", true, 0),
        (
            "type Broken = { hidden: string;",
            "hidden: string",
            "",
            true,
            0,
        ),
    ] {
        let text = format!("{healthy}\n{refused}\n");
        let tree = control_tree(text.as_bytes());
        assert_eq!(tree.root_node().has_error(), recovery, "{refused}");
        if !recovery {
            let property = node(&tree, written_range(&text, property_text), expected_kind);
            if expected_kind == "property_signature" {
                let name = property.child_by_field_name("name").unwrap();
                let body = property.parent().unwrap();
                if refused.starts_with("const anonymous:") {
                    let arguments = body.parent().unwrap();
                    assert_eq!(arguments.kind(), "type_arguments");
                    assert_eq!(&text.as_bytes()[body.byte_range()], b"{ hidden: string }");
                    let generic = arguments.parent().unwrap();
                    assert_eq!(generic.kind(), "generic_type");
                    assert_eq!(generic.parent().unwrap().kind(), "type_annotation");
                }
                if refused.starts_with("type Nested =") {
                    let annotation = body.parent().unwrap();
                    assert_eq!(annotation.kind(), "type_annotation");
                    let deeper = annotation.parent().unwrap();
                    assert_eq!(deeper.kind(), "property_signature");
                    let name = deeper.child_by_field_name("name").unwrap();
                    assert_eq!(&text.as_bytes()[name.byte_range()], b"deeper");
                    assert_eq!(
                        deeper.parent().unwrap().parent().unwrap().kind(),
                        "type_annotation"
                    );
                }
                let direct = body.kind() == "object_type"
                    && body.parent().is_some_and(|owner| {
                        owner.kind() == "type_alias_declaration"
                            && owner.child_by_field_name("value") == Some(body)
                    });
                assert!(
                    !direct || name.kind() != "property_identifier",
                    "nonvacuous native refusal shape"
                );
            }
        }
        let selected = control_case("src/refused-properties.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
        control_property(
            &fixture,
            &parsed,
            &output,
            &text,
            "Healthy",
            healthy,
            "safe",
            "safe: number",
            false,
        );
        let hidden = text.rfind(property_text).unwrap();
        assert!(
            !parsed.facts().iter().any(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span().start_byte() >= u64::try_from(hidden).unwrap()
            }),
            "unsupported property has no native Field declaration"
        );
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture,
            &parsed,
            &output,
            "hidden",
            opaque_members,
        );
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture, &parsed, &output, "key", 0,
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
}

#[test]
fn alias_fields_and_local_aliases_do_not_escape_into_outer_bindings() {
    let alias = "type Outer = { value: string };";
    let local = "type Local = { privateName: string };";
    let text = format!(
        "const value = 1;\n{alias}\nfunction owner() {{ {local} return null as unknown as Local; }}\nvalue; privateName; let outside: Local;\n"
    );
    let selected = control_case("src/property-bindings.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    let value = control_property(
        &fixture,
        &parsed,
        &output,
        &text,
        "Outer",
        alias,
        "value",
        "value: string",
        false,
    );
    let private = control_property(
        &fixture,
        &parsed,
        &output,
        &text,
        "Local",
        local,
        "privateName",
        "privateName: string",
        false,
    );
    let start = text.find(local).unwrap() + local.find("Local").unwrap();
    let (local_definition, local_alias) = definition(
        &fixture,
        &output,
        "Local",
        EntityKind::TypeAlias,
        (start, start + 5),
        written_range(&text, local),
    );
    assert_eq!(local_definition.syntax_kind, LOCAL_ALIAS_NAME);
    let outer_name = text.find("Outer").unwrap();
    let (outer_definition, _) = definition(
        &fixture,
        &output,
        "Outer",
        EntityKind::TypeAlias,
        (outer_name, outer_name + 5),
        written_range(&text, alias),
    );
    assert_eq!(
        outer_definition.syntax_kind,
        "typescript.type_identifier.definition"
    );
    for name in ["value", "privateName", "Local"] {
        let start = text.rfind(name).unwrap();
        let sites = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span() == span(&fixture, (start, start + name.len()))
                    && matches!(
                        site.role,
                        OccurrenceRole::Reference | OccurrenceRole::TypeUse
                    )
            })
            .collect::<Vec<_>>();
        assert!(
            !sites.is_empty(),
            "outer authored use remains observable: {name}"
        );
        for site in sites {
            let excluded = [value, private, local_alias.id];
            match &site.target {
                OccurrenceTarget::Resolved { symbol } => assert!(!excluded.contains(symbol)),
                OccurrenceTarget::Candidates { symbols, .. } => {
                    assert!(symbols.iter().all(|symbol| !excluded.contains(symbol)))
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
    }
}

#[test]
fn alias_fields_preserve_physical_utf16_spans_and_raw_source_evidence() {
    for (alias, union) in [
        ("type Encoded = { readonly \u{3bb}?: string };", false),
        (
            "type Encoded = Record<string, string | undefined> & { readonly \u{3bb}?: string } & { other: number };",
            false,
        ),
        (
            "type Encoded = null | { readonly \u{3bb}?: string } | { other: number };",
            true,
        ),
    ] {
        let text = format!("// \u{394}\u{1f642}\r\n{alias}\r\n");
        for (encoding, little) in [("utf-16le", true), ("utf-16be", false)] {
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
            let selected = control_case("src/encoded-properties.ts");
            let fixture = Fixture::new(selected, &raw);
            let (parsed, output) =
                control_frame(&fixture, selected, EncodingId::new(encoding).unwrap());
            if union {
                union_fields(
                    &fixture,
                    &parsed,
                    &output,
                    &text,
                    ("Encoded", alias),
                    &[
                        ("\u{3bb}", "readonly \u{3bb}?: string"),
                        ("other", "other: number"),
                    ],
                    true,
                );
            } else {
                control_property(
                    &fixture,
                    &parsed,
                    &output,
                    &text,
                    "Encoded",
                    alias,
                    "\u{3bb}",
                    "readonly \u{3bb}?: string",
                    true,
                );
            }
            assert_eq!(output.document().files[0].encoding, encoding);
            assert_eq!(
                output.document().files[0].byte_length,
                u64::try_from(raw.len()).unwrap()
            );
            let logical = written_range(&text, "\u{3bb}");
            let physical = physical_range(&text, logical, true);
            let expected = "\u{3bb}"
                .encode_utf16()
                .flat_map(|unit| {
                    if little {
                        unit.to_le_bytes()
                    } else {
                        unit.to_be_bytes()
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(&raw[physical.0..physical.1], expected);
            assert_ne!(
                content_hash(&raw[physical.0..physical.1]),
                content_hash("\u{3bb}".as_bytes())
            );
            assert!(
                output
                    .document()
                    .occurrences
                    .iter()
                    .all(|site| site.source.content_hash() == content_hash(&raw))
            );
        }
    }
}

#[test]
fn alias_fields_replay_at_exact_required_budget_and_reject_cancelled_work() {
    for (alias, union) in [
        ("type Replay<T> = { readonly value?: T };", false),
        (
            "type Replay<T> = Record<string, T | undefined> & { readonly value?: T } & { other: number };",
            false,
        ),
        (
            "type Replay<T> = T | { readonly value?: T } | { other: number };",
            true,
        ),
    ] {
        let selected = control_case("src/replay-properties.ts");
        let fixture = Fixture::new(selected, alias.as_bytes());
        let native = Arc::new(provider());
        let frontend = analyzer(&native, selected);
        let budget = limits();
        let input = request(&fixture.snapshot, &fixture.source, selected, &budget);
        let required = native
            .required_syntax_fact_count(&input.to_parse_request(), &deadline())
            .unwrap();
        assert!(required > 1);
        let exact = limits_with_syntax_records(required);
        let exact_input = request(&fixture.snapshot, &fixture.source, selected, &exact);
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
        let field_ids = |fixture: &Fixture, parsed: &ParseOutput, output: &AnalysisOutput| {
            if union {
                union_fields(
                    fixture,
                    parsed,
                    output,
                    alias,
                    ("Replay", alias),
                    &[("value", "readonly value?: T"), ("other", "other: number")],
                    false,
                )
            } else {
                vec![control_property(
                    fixture,
                    parsed,
                    output,
                    alias,
                    "Replay",
                    alias,
                    "value",
                    "readonly value?: T",
                    false,
                )]
            }
        };
        let fields = field_ids(&fixture, &parsed, &fresh);
        let next = fixture.next_generation();
        let next_input = request(&next.snapshot, &next.source, selected, &exact);
        let replay = frontend
            .analyze_from_artifact(
                &next_input,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let rebound = execute_parse(
            native.as_ref(),
            &next_input.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        assert_eq!(field_ids(&next, &rebound, &replay), fields);
        assert_ne!(fixture.source.generation(), next.source.generation());
        assert!(
            replay
                .document()
                .occurrences
                .iter()
                .all(|site| site.source.generation() == next.source.generation())
        );
        assert_eq!(
            fresh
                .document()
                .entities
                .iter()
                .map(|entity| entity.id)
                .collect::<BTreeSet<_>>(),
            replay
                .document()
                .entities
                .iter()
                .map(|entity| entity.id)
                .collect::<BTreeSet<_>>()
        );
        validate_ir_document(replay.document(), exact.ir(), &ExtensionSupport::default()).unwrap();
        let small = limits_with_syntax_records(required - 1);
        let error = frontend
            .analyze_and_capture(
                &request(&fixture.snapshot, &fixture.source, selected, &small),
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap_err();
        assert!(
            matches!(error, AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::RequiredSyntaxFacts, observed, limit,
        }) if observed == required && limit == required - 1),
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

const LOCAL_ALIAS_NAME: &str = "typescript.local_type_alias.type_identifier.definition";
const LOCAL_ALIAS_USE: &str = "typescript.local_type_alias.type_use.reference";
const LOCAL_ALIAS_BLOCKED: &str = "typescript.local_type_alias.unavailable_type_use.reference";
const PARAMETER_USE: &str = "typescript.type_parameter.type_use.reference";
const PARAMETER_BLOCKED: &str = "typescript.type_parameter.unavailable_type_use.reference";

fn local_alias<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    text: &str,
    name: &str,
    full: &str,
    utf16: bool,
) -> &'a EntityRecord {
    let full_range = written_range(text, full);
    let start = full_range.0 + full.find(name).unwrap();
    let (site, entity) = definition(
        fixture,
        output,
        name,
        EntityKind::TypeAlias,
        physical_range(text, (start, start + name.len()), utf16),
        physical_range(text, full_range, utf16),
    );
    assert_eq!(site.syntax_kind, LOCAL_ALIAS_NAME);
    entity
}

fn local_use<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    text: &str,
    fragment: &str,
    name: &str,
    utf16: bool,
) -> &'a OccurrenceRecord {
    let written = written_range(text, fragment);
    let start = written.0 + fragment.rfind(name).unwrap();
    let expected = span(
        fixture,
        physical_range(text, (start, start + name.len()), utf16),
    );
    let sites = output
        .document()
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::TypeUse && site.source.span() == expected)
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 1, "one observable native TypeUse: {fragment}");
    source(
        &sites[0].source,
        fixture,
        physical_range(text, (start, start + name.len()), utf16),
    );
    assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
    assert_eq!(sites[0].evidence.source.as_ref(), Some(&sites[0].source));
    sites[0]
}

fn local_candidate(site: &OccurrenceRecord, alias: SymbolId) {
    assert_eq!(site.syntax_kind, LOCAL_ALIAS_USE);
    assert_eq!(
        site.target,
        OccurrenceTarget::Candidates {
            symbols: vec![alias],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        }
    );
    assert_eq!(
        site.evidence.derivation,
        vec![rootlight_ir::FactRef::Entity(alias)]
    );
    assert_eq!(site.confidence.get(), 399);
}

#[test]
fn local_alias_type_uses_keep_candidate_authority_in_named_and_arrow_scopes() {
    let local = "type Local<T> = { privateName: T };";
    let first = "type TestShape = { id: string; template: string };";
    let second = "type ComponentShape = { test: TestShape; test2: TestShape };";
    let root_alias = "type Local = number;";
    let text = format!(
        "export {root_alias}\nfunction owner() {{ let before: Local<string>; {local} let after: Local<number>; }}\ndescribe('ref', () => {{ {first} {second} let components: ComponentShape; }});\nlet outside: Local;\nnamespace PublicSpace {{ export type Namespaced = string; }}\ndeclare global {{ type GlobalAlias = number; }}\n"
    );
    for path in ["src/local-aliases.ts", "src/local-aliases.tsx"] {
        let selected = control_case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
        let local = local_alias(&fixture, &output, &text, "Local", local, false);
        let first = local_alias(&fixture, &output, &text, "TestShape", first, false);
        let second = local_alias(&fixture, &output, &text, "ComponentShape", second, false);
        for (fragment, name, alias) in [
            ("before: Local<string>", "Local", local.id),
            ("after: Local<number>", "Local", local.id),
            ("test: TestShape", "TestShape", first.id),
            ("test2: TestShape", "TestShape", first.id),
            ("components: ComponentShape", "ComponentShape", second.id),
        ] {
            local_candidate(
                local_use(&fixture, &output, &text, fragment, name, false),
                alias,
            );
        }
        let start = text.find(root_alias).unwrap() + "type ".len();
        let (site, global) = definition(
            &fixture,
            &output,
            "Local",
            EntityKind::TypeAlias,
            (start, start + 5),
            written_range(&text, root_alias),
        );
        assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
        assert_ne!(global.id, local.id);
        let outside = local_use(&fixture, &output, &text, "outside: Local", "Local", false);
        assert_eq!(outside.syntax_kind, "typescript.type_identifier.reference");
        assert!(matches!(
            outside.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        for name in ["Namespaced", "GlobalAlias"] {
            let range = written_range(&text, name);
            let definitions = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.span() == span(&fixture, range)
                        && fact.syntax_kind().as_str() == "typescript.type_identifier.definition"
                })
                .count();
            assert_eq!(
                definitions, 1,
                "ambient namespace names retain their existing marker"
            );
        }
    }
    escaped_local_alias_names_keep_authored_sources_and_canonical_use_hashes();
}

#[test]
fn local_alias_type_uses_stop_at_shadowed_ambiguous_and_recovered_bindings() {
    let outer = "type Local = { outer: string };";
    let inner = "type Local = { inner: number };";
    let text = format!(
        "function owner() {{ {outer} function nested() {{ {inner} let nested: Local; }} function generic<Local>(value: Local) {{ let shadow: Local; }} let restored: Local; }}\n"
    );
    let selected = control_case("src/local-alias-barriers.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (_, output) = control_frame(&fixture, selected, EncodingId::utf8());
    let outer_id = local_alias(&fixture, &output, &text, "Local", outer, false).id;
    let inner_id = local_alias(&fixture, &output, &text, "Local", inner, false).id;
    assert_ne!(outer_id, inner_id);
    local_candidate(
        local_use(&fixture, &output, &text, "nested: Local", "Local", false),
        inner_id,
    );
    local_candidate(
        local_use(&fixture, &output, &text, "restored: Local", "Local", false),
        outer_id,
    );
    let (parameter_site, parameter) =
        ordinary_parameter(&fixture, &output, &text, "generic<Local>", "Local", false);
    assert_ne!(parameter.id, outer_id);
    assert_ne!(parameter.id, inner_id);
    let generic = "function generic<Local>(value: Local) { let shadow: Local; }";
    let generic_start = text.find(generic).unwrap() + "function ".len();
    let (_, owner) = definition(
        &fixture,
        &output,
        "generic",
        EntityKind::Function,
        (generic_start, generic_start + "generic".len()),
        written_range(&text, generic),
    );
    let parameter_start = text.find("generic<Local>").unwrap() + "generic<".len();
    owned(
        &fixture,
        &output,
        parameter_site,
        parameter,
        owner.id,
        (parameter_start, parameter_start + "Local".len()),
    );
    for fragment in ["value: Local", "shadow: Local"] {
        type_parameter_candidate(
            local_use(&fixture, &output, &text, fragment, "Local", false),
            parameter.id,
        );
    }
    let text = "function owner() { type Local = { first: string }; type Local = { second: number }; let ambiguous: Local; }\n";
    let fixture = Fixture::new(selected, text.as_bytes());
    let (_, output) = control_frame(&fixture, selected, EncodingId::utf8());
    let site = local_use(&fixture, &output, text, "ambiguous: Local", "Local", false);
    assert_eq!(site.syntax_kind, LOCAL_ALIAS_BLOCKED);
    assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    let text = "function healthy() { type Healthy = { safe: string }; let valid: Healthy; }\nfunction broken() { type Broken = { missing: ; }; let unsafeUse: Broken; }\n";
    let fixture = Fixture::new(selected, text.as_bytes());
    let (_, output) = control_frame(&fixture, selected, EncodingId::utf8());
    local_alias(
        &fixture,
        &output,
        text,
        "Healthy",
        "type Healthy = { safe: string };",
        false,
    );
    local_alias(
        &fixture,
        &output,
        text,
        "Broken",
        "type Broken = { missing: ; };",
        false,
    );
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.reason == SkippedRegionReason::ParseError)
    );
    assert!(
        output
            .document()
            .occurrences
            .iter()
            .all(|site| site.syntax_kind != LOCAL_ALIAS_USE),
        "an incomplete native parse cannot certify type-use availability"
    );
}

#[test]
fn local_alias_candidate_certificates_rebind_encoded_sources_and_admit_required_facts() {
    let alias = "type \u{3bb}<T> = { value: T };";
    let text = format!(
        "// \u{394}\u{1f642}\r\nfunction owner() {{ {alias} let inside: \u{3bb}<string>; }}\r\nlet outside: \u{3bb}<number>;\r\n"
    );
    for (encoding, little) in [("utf-16le", true), ("utf-16be", false)] {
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
        let selected = control_case("src/local-alias-encoded.ts");
        let fixture = Fixture::new(selected, &raw);
        let native = Arc::new(provider());
        let frontend = analyzer(&native, selected);
        let budget = limits();
        let input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(selected),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(false);
        let (fresh, artifact) = frontend
            .analyze_and_capture(
                &input,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        validate_ir_document(fresh.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        let target = local_alias(&fixture, &fresh, &text, "\u{3bb}", alias, true).id;
        let (_, type_parameter) = ordinary_parameter(&fixture, &fresh, &text, "<T>", "T", true);
        let parameter_id = type_parameter.id;
        type_parameter_candidate(
            local_use(&fixture, &fresh, &text, "value: T", "T", true),
            parameter_id,
        );
        local_candidate(
            local_use(
                &fixture,
                &fresh,
                &text,
                "inside: \u{3bb}<string>",
                "\u{3bb}",
                true,
            ),
            target,
        );
        let outside = local_use(
            &fixture,
            &fresh,
            &text,
            "outside: \u{3bb}<number>",
            "\u{3bb}",
            true,
        );
        assert_eq!(outside.syntax_kind, "typescript.type_identifier.reference");
        assert!(matches!(
            outside.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        let next = fixture.next_generation();
        let next_input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&next.snapshot, &next.source).unwrap(),
            language(selected),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(false);
        let replay = frontend
            .analyze_from_artifact(
                &next_input,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(
            local_alias(&next, &replay, &text, "\u{3bb}", alias, true).id,
            target
        );
        local_candidate(
            local_use(
                &next,
                &replay,
                &text,
                "inside: \u{3bb}<string>",
                "\u{3bb}",
                true,
            ),
            target,
        );

        let (_, parameter) = ordinary_parameter(&next, &replay, &text, "<T>", "T", true);
        assert_eq!(parameter.id, parameter_id);
        type_parameter_candidate(
            local_use(&next, &replay, &text, "value: T", "T", true),
            parameter_id,
        );
        assert!(
            replay
                .document()
                .occurrences
                .iter()
                .all(|site| site.source.generation() == next.source.generation()
                    && site.source.content_hash() == content_hash(&raw))
        );
        let required = native
            .required_syntax_fact_count(&input.to_parse_request(), &deadline())
            .unwrap();
        let exact = limits_with_syntax_records(required);
        let exact_input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(selected),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &exact,
        )
        .unwrap()
        .with_generated_status(false);
        let (floor, _) = frontend
            .analyze_and_capture(
                &exact_input,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(
            local_alias(&fixture, &floor, &text, "\u{3bb}", alias, true).id,
            target
        );
        let (_, parameter) = ordinary_parameter(&fixture, &floor, &text, "<T>", "T", true);
        assert_eq!(parameter.id, parameter_id);
        let small = limits_with_syntax_records(required - 1);
        let small_input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(selected),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &small,
        )
        .unwrap()
        .with_generated_status(false);
        assert!(
            matches!(frontend.analyze_and_capture(&small_input, ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback, &deadline()),
            Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit }))
                if observed == required && limit == required - 1)
        );
        let cancelled = Cancellation::new();
        assert!(cancelled.cancel(CancellationReason::ClientRequest));
        assert!(matches!(
            frontend.analyze_from_artifact(
                &input,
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

fn escaped_local_alias_names_keep_authored_sources_and_canonical_use_hashes() {
    for (definition_spelling, use_spelling) in [(r"Lo\u0063al", "Local"), ("Local", r"\u004cocal")]
    {
        let alias = format!("type {definition_spelling} = {{ value: string }};");
        let text = format!("function owner() {{ {alias} let inside: {use_spelling}; }}\n");
        let selected = control_case("src/escaped-local-alias.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (_, output) = control_frame(&fixture, selected, EncodingId::utf8());
        let start = text.find(&alias).unwrap() + "type ".len();
        let definitions = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span()
                        == span(&fixture, (start, start + definition_spelling.len()))
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].syntax_kind, LOCAL_ALIAS_NAME);
        assert_eq!(
            definitions[0].syntactic_text_hash,
            content_hash(definition_spelling.as_bytes())
        );
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("authored alias Definition resolves")
        };
        let aliases = output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.id == symbol)
            .collect::<Vec<_>>();
        assert_eq!(aliases.len(), 1);
        assert_eq!(aliases[0].kind, EntityKind::TypeAlias);
        assert_eq!(aliases[0].canonical_name, "Local");
        source(
            aliases[0].evidence.source.as_ref().unwrap(),
            &fixture,
            written_range(&text, &alias),
        );
        let start = text.find("inside: ").unwrap() + "inside: ".len();
        let uses = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::TypeUse
                    && site.source.span() == span(&fixture, (start, start + use_spelling.len()))
            })
            .collect::<Vec<_>>();
        assert_eq!(uses.len(), 1);
        local_candidate(uses[0], symbol);
        assert_eq!(
            uses[0].syntactic_text_hash,
            content_hash(b"Local"),
            "existing native reference hash remains canonical"
        );
        assert_eq!(
            &text.as_bytes()[start..start + use_spelling.len()],
            use_spelling.as_bytes()
        );
    }
}

fn ordinary_parameter<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    text: &str,
    fragment: &str,
    name: &str,
    utf16: bool,
) -> (&'a OccurrenceRecord, &'a EntityRecord) {
    let range = written_range(text, fragment);
    let start = range.0 + fragment.rfind(name).unwrap();
    let range = physical_range(text, (start, start + name.len()), utf16);
    let (site, parameter) = definition(
        fixture,
        output,
        name,
        EntityKind::TypeParameter,
        range,
        range,
    );
    assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
    source(site.evidence.source.as_ref().unwrap(), fixture, range);
    (site, parameter)
}

fn type_parameter_candidate(site: &OccurrenceRecord, parameter: SymbolId) {
    assert_eq!(site.syntax_kind, PARAMETER_USE);
    assert_eq!(
        site.target,
        OccurrenceTarget::Candidates {
            symbols: vec![parameter],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        }
    );
    assert_eq!(
        site.evidence.derivation,
        vec![rootlight_ir::FactRef::Entity(parameter)]
    );
    assert_eq!(site.confidence.get(), 399);
}

#[test]
fn generic_parameters_keep_source_scope_and_refuse_unproven_binders() {
    let text = "import type { Imported } from './remote';\nexport type Root = number;\ntype RootOwner<Root> = { rootInside: Root };\ntype ImportOwner<Imported> = { importedInside: Imported };\nconst Generic = class Internal<ClassType> { value: ClassType };\nlet rootOutside: Root; let importOutside: Imported;\nfunction opaqueOwner<Opaque>() { let beforeOpaque: Opaque; const OpaqueClass = class<Opaque> { value: Opaque }; let afterOpaque: Opaque; }\nlet opaqueOutside: Opaque;\ntype Duplicate<Repeated, Repeated> = { duplicateUse: Repeated };\ntype InferBarrier<Emits> = string extends infer Emits ? Emits : never;\ntype MappedBarrier<Emits> = { [Emits in 'x']: Emits };\n";
    let selected = control_case("src/generic-type-scope.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    assert_eq!(
        parsed.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(
        parsed
            .facts()
            .iter()
            .all(|fact| fact.syntax_kind().as_str() != LOCAL_ALIAS_NAME),
        "ordinary parameters activate without a local Alias marker"
    );
    for (owner, name, uses) in [
        ("RootOwner<Root>", "Root", &["rootInside: Root"][..]),
        (
            "ImportOwner<Imported>",
            "Imported",
            &["importedInside: Imported"][..],
        ),
        (
            "Internal<ClassType>",
            "ClassType",
            &["value: ClassType"][..],
        ),
        (
            "opaqueOwner<Opaque>",
            "Opaque",
            &["beforeOpaque: Opaque", "afterOpaque: Opaque"][..],
        ),
    ] {
        let (_, parameter) = ordinary_parameter(&fixture, &output, text, owner, name, false);
        for fragment in uses {
            type_parameter_candidate(
                local_use(&fixture, &output, text, fragment, name, false),
                parameter.id,
            );
        }
    }
    let root_name = text.find("type Root").unwrap() + "type ".len();
    let (root_definition, root) = definition(
        &fixture,
        &output,
        "Root",
        EntityKind::TypeAlias,
        (root_name, root_name + 4),
        written_range(text, "type Root = number;"),
    );
    assert_eq!(
        root_definition.syntax_kind,
        "typescript.type_identifier.definition"
    );
    let (_, parameter) =
        ordinary_parameter(&fixture, &output, text, "RootOwner<Root>", "Root", false);
    assert_ne!(root.id, parameter.id);
    for (fragment, name) in [
        ("rootOutside: Root", "Root"),
        ("importOutside: Imported", "Imported"),
        ("opaqueOutside: Opaque", "Opaque"),
    ] {
        let site = local_use(&fixture, &output, text, fragment, name, false);
        assert_eq!(site.syntax_kind, "typescript.type_identifier.reference");
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    }
    let import_name = text.find("Imported").unwrap();
    assert!(
        parsed
            .facts()
            .iter()
            .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                && fact.span() == span(&fixture, (import_name, import_name + "Imported".len()))
                && fact.syntax_kind().as_str() == "typescript.type_import_binding.declaration")
    );
    let opaque = local_use(
        &fixture,
        &output,
        text,
        "class<Opaque> { value: Opaque",
        "Opaque",
        false,
    );
    let (_, inner_parameter) =
        ordinary_parameter(&fixture, &output, text, "class<Opaque>", "Opaque", false);
    let (_, outer_parameter) = ordinary_parameter(
        &fixture,
        &output,
        text,
        "opaqueOwner<Opaque>",
        "Opaque",
        false,
    );
    assert_ne!(inner_parameter.id, outer_parameter.id);
    type_parameter_candidate(opaque, inner_parameter.id);
    let repeated = written_range(text, "Repeated, Repeated");
    let repeated_definitions = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.type_parameter.declaration"
                && fact.span().start_byte() >= u64::try_from(repeated.0).unwrap()
                && fact.span().end_byte() <= u64::try_from(repeated.1).unwrap()
        })
        .count();
    assert_eq!(
        repeated_definitions, 2,
        "both authored duplicate parameters are observable"
    );
    for (fragment, name) in [
        ("duplicateUse: Repeated", "Repeated"),
        ("? Emits :", "Emits"),
        ("[Emits in 'x']: Emits", "Emits"),
    ] {
        let site = local_use(&fixture, &output, text, fragment, name, false);
        assert_eq!(site.syntax_kind, PARAMETER_BLOCKED);
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    }
    for marker in [
        "typescript.infer_parameter.declaration",
        "typescript.mapped_type_parameter.declaration",
    ] {
        assert!(
            parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == marker),
            "nonvacuous conservative binder: {marker}"
        );
    }
    for (written, reference) in [(r"E\u006dits", "Emits"), ("Emits", r"\u0045mits")] {
        let text = format!("type Escaped<{written}> = {{ escapedUse: {reference} }};\n");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (_, output) = control_frame(&fixture, selected, EncodingId::utf8());
        let start = text.find(written).unwrap();
        let name_range = (start, start + written.len());
        let definitions = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span() == span(&fixture, name_range)
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].syntax_kind,
            "typescript.type_identifier.definition"
        );
        assert_eq!(
            definitions[0].syntactic_text_hash,
            content_hash(written.as_bytes())
        );
        source(
            definitions[0].evidence.source.as_ref().unwrap(),
            &fixture,
            name_range,
        );
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("the authored ordinary parameter Definition resolves")
        };
        let parameter = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(parameter.kind, EntityKind::TypeParameter);
        assert_eq!(parameter.canonical_name, "Emits");
        let use_start = text.find("escapedUse: ").unwrap() + "escapedUse: ".len();
        let use_range = (use_start, use_start + reference.len());
        let uses = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::TypeUse
                    && site.source.span() == span(&fixture, use_range)
            })
            .collect::<Vec<_>>();
        assert_eq!(uses.len(), 1);
        source(&uses[0].source, &fixture, use_range);
        assert_eq!(uses[0].syntactic_text_hash, content_hash(b"Emits"));
        type_parameter_candidate(uses[0], symbol);
    }
    let text = "type Healthy<Scope> = { healthyUse: Scope }; type Missing< = string> = Missing;\n";
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    ordinary_parameter(&fixture, &output, text, "Healthy<Scope>", "Scope", false);
    assert_ne!(
        parsed.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.reason == SkippedRegionReason::ParseError)
    );
    assert!(
        output
            .document()
            .occurrences
            .iter()
            .all(|site| site.syntax_kind != PARAMETER_USE),
        "missing recovered binder evidence cannot certify parameter availability"
    );
}

#[test]
fn generic_anonymous_class_parameters_keep_their_actual_native_scope() {
    let text = "type Hidden = boolean;\nfunction returning<T>() { let beforeReturn: Hidden; return class<Hidden> { value!: Hidden }; let afterReturn: Hidden; }\nfunction calling<T>() { let beforeCall: Hidden; consume(class<Hidden> { field!: Hidden }); let afterCall: Hidden; }\nfunction defaults<T>(value = class<Hidden> { defaultValue!: Hidden }, outsideDefault?: Hidden) { let bodyDefault: Hidden; }\nconst expression = <Outer,>() => [null as Hidden, class<Hidden> { expressionValue!: Hidden }, null as Hidden];\nfunction decorated<T>(value = @decorate class<DecoratedHidden> { decoratedValue!: DecoratedHidden }, named = @decorate class NamedDecorated<NamedHidden> { namedValue!: NamedHidden }, outsideDecorator?: DecoratedHidden, namedOutside?: NamedHidden) { let bodyDecorator: DecoratedHidden; let namedBody: NamedHidden; }\nlet outsideAll: Hidden;\n";
    for path in [
        "src/generic-anonymous-class.ts",
        "src/generic-anonymous-class.tsx",
    ] {
        let selected = control_case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
        assert_eq!(
            parsed.report().coverage().status(),
            CoverageStatus::Complete
        );
        let mut parameters = std::collections::BTreeSet::new();
        for (class, usage, name, anonymous) in [
            (
                "class<Hidden> { value!: Hidden }",
                "value!: Hidden",
                "Hidden",
                true,
            ),
            (
                "class<Hidden> { field!: Hidden }",
                "field!: Hidden",
                "Hidden",
                true,
            ),
            (
                "class<Hidden> { defaultValue!: Hidden }",
                "defaultValue!: Hidden",
                "Hidden",
                true,
            ),
            (
                "class<Hidden> { expressionValue!: Hidden }",
                "expressionValue!: Hidden",
                "Hidden",
                true,
            ),
            (
                "@decorate class<DecoratedHidden> { decoratedValue!: DecoratedHidden }",
                "decoratedValue!: DecoratedHidden",
                "DecoratedHidden",
                true,
            ),
            (
                "@decorate class NamedDecorated<NamedHidden> { namedValue!: NamedHidden }",
                "namedValue!: NamedHidden",
                "NamedHidden",
                false,
            ),
        ] {
            let full = written_range(text, class);
            let scopes = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Scope
                        && fact.syntax_kind().as_str() == "typescript.class_expression.scope"
                        && fact.span() == span(&fixture, full)
                })
                .collect::<Vec<_>>();
            assert_eq!(scopes.len(), 1, "one exact generic class-expression Scope");
            if anonymous {
                assert!(
                    !parsed
                        .facts()
                        .iter()
                        .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                            && fact.span() == span(&fixture, full)),
                    "no anonymous Class entity is invented"
                );
            }
            let name_start = full.0 + class.find('<').unwrap() + 1;
            let name_span = (name_start, name_start + name.len());
            let declarations = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.type_parameter.declaration"
                        && fact.span() == span(&fixture, name_span)
                })
                .collect::<Vec<_>>();
            assert_eq!(declarations.len(), 1);
            let mut parent = declarations[0].parent();
            let mut nearest_scope = None;
            for _ in 0..parsed.facts().len() {
                let Some(id) = parent else { break };
                let ancestor = parsed
                    .facts()
                    .iter()
                    .find(|fact| fact.local_id() == id)
                    .unwrap();
                if ancestor.kind() == SyntaxFactKind::Scope {
                    nearest_scope = Some(id);
                    break;
                }
                parent = ancestor.parent();
            }
            assert_eq!(nearest_scope, Some(scopes[0].local_id()));
            let (site, parameter) = definition(
                &fixture,
                &output,
                name,
                EntityKind::TypeParameter,
                name_span,
                name_span,
            );
            assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
            assert!(
                parameters.insert(parameter.id),
                "each actual owner has its own parameter identity"
            );
            type_parameter_candidate(
                local_use(&fixture, &output, text, usage, name, false),
                parameter.id,
            );
        }
        for (fragment, name) in [
            ("beforeReturn: Hidden", "Hidden"),
            ("afterReturn: Hidden", "Hidden"),
            ("beforeCall: Hidden", "Hidden"),
            ("afterCall: Hidden", "Hidden"),
            ("outsideDefault?: Hidden", "Hidden"),
            ("bodyDefault: Hidden", "Hidden"),
            ("outsideAll: Hidden", "Hidden"),
            ("outsideDecorator?: DecoratedHidden", "DecoratedHidden"),
            ("bodyDecorator: DecoratedHidden", "DecoratedHidden"),
            ("namedOutside?: NamedHidden", "NamedHidden"),
            ("namedBody: NamedHidden", "NamedHidden"),
        ] {
            let site = local_use(&fixture, &output, text, fragment, name, false);
            assert_eq!(site.syntax_kind, "typescript.type_identifier.reference");
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        }
        let expression =
            "[null as Hidden, class<Hidden> { expressionValue!: Hidden }, null as Hidden]";
        let full = written_range(text, expression);
        for start in [full.0 + "[null as ".len(), full.1 - "Hidden]".len()] {
            let sites = output
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::TypeUse
                        && site.source.span() == span(&fixture, (start, start + "Hidden".len()))
                })
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].syntax_kind, "typescript.type_identifier.reference");
            assert!(matches!(
                sites[0].target,
                OccurrenceTarget::Unresolved { .. }
            ));
        }
    }
}

#[test]
fn intersection_fields_keep_named_alias_owners_across_clean_operand_paths() {
    let healthy = "type Healthy = { retained: number };";
    let intersection = "type Intersection = { hidden: string } & Healthy;";
    let multi = "type Multi<T> = Record<string, T | undefined> & { readonly first?: T; nested: { child: string } } & { second: number };";
    let leading = "type Leading = & { lead: number };";
    let separate = "type Separate = Healthy & { first: boolean };";
    let text = format!("{healthy}\n{intersection}\nexport {multi}\n{leading}\n{separate}\n");
    let tree = control_tree(text.as_bytes());
    assert!(!tree.root_node().has_error());
    let controls = [
        ("hidden", "hidden: string", "Intersection", intersection, 1),
        ("first", "readonly first?: T", "Multi", multi, 2),
        ("nested", "nested: { child: string }", "Multi", multi, 2),
        ("second", "second: number", "Multi", multi, 1),
        ("lead", "lead: number", "Leading", leading, 1),
        ("first", "first: boolean", "Separate", separate, 1),
    ];
    for (_, property, _, alias, minimum_hops) in controls {
        let property = node(&tree, written_range(&text, property), "property_signature");
        let owner = node(&tree, written_range(&text, alias), "type_alias_declaration");
        let mut value = property.parent().unwrap();
        assert_eq!(value.kind(), "object_type");
        let mut hops = 0;
        while let Some(parent) = value
            .parent()
            .filter(|parent| parent.kind() == "intersection_type")
        {
            assert!(!parent.is_missing() && !parent.has_error());
            hops += 1;
            value = parent;
        }
        assert!(hops >= minimum_hops);
        assert_eq!(value.parent(), Some(owner));
        assert_eq!(owner.child_by_field_name("value"), Some(value));
    }
    for path in [
        "src/intersection-properties.ts",
        "src/intersection-properties.tsx",
    ] {
        let selected = control_case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
        let mut identities = std::collections::BTreeSet::new();
        for (name, property, owner, alias, _) in controls {
            assert!(
                identities.insert(control_property(
                    &fixture, &parsed, &output, &text, owner, alias, name, property, false
                )),
                "written fields keep distinct actual owners"
            );
        }
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture, &parsed, &output, "child", 1,
        );
        control_property(
            &fixture,
            &parsed,
            &output,
            &text,
            "Healthy",
            healthy,
            "retained",
            "retained: number",
            false,
        );
    }
}

#[test]
fn intersection_fields_refuse_crossed_wrappers_duplicates_and_escaped_names() {
    let healthy = "type Healthy = { retained: number };";
    for (refused, wrapper, opaque_members) in [
        (
            "type UnionPath = { hidden: string } & Healthy | null;",
            "union_type",
            1,
        ),
        (
            "type Conditional<T> = T extends string ? { hidden: string } & Healthy : never;",
            "conditional_type",
            1,
        ),
        (
            "type ArgumentPath = Array<{ hidden: string } & Healthy>;",
            "type_arguments",
            1,
        ),
        (
            "type WrappedPath = ({ hidden: string } & Healthy);",
            "parenthesized_type",
            0,
        ),
        (
            "type NestedPath = { wrapper: { hidden: string } & Healthy };",
            "type_annotation",
            1,
        ),
        (
            "declare const argument: { hidden: string } & Healthy;",
            "type_annotation",
            1,
        ),
    ] {
        let text = format!("{healthy}\n{refused}\n");
        let tree = control_tree(text.as_bytes());
        assert!(!tree.root_node().has_error());
        let property = node(
            &tree,
            written_range(&text, "hidden: string"),
            "property_signature",
        );
        let mut value = property.parent().unwrap();
        assert_eq!(value.kind(), "object_type");
        let mut hops = 0;
        while let Some(parent) = value
            .parent()
            .filter(|parent| parent.kind() == "intersection_type")
        {
            value = parent;
            hops += 1;
        }
        assert!(
            hops > 0,
            "the new query actually encounters this object operand"
        );
        assert_eq!(value.parent().unwrap().kind(), wrapper);
        let selected = control_case("src/refused-intersections.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
        control_property(
            &fixture,
            &parsed,
            &output,
            &text,
            "Healthy",
            healthy,
            "retained",
            "retained: number",
            false,
        );
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture,
            &parsed,
            &output,
            "hidden",
            opaque_members,
        );
        let full = written_range(&text, "hidden: string");
        assert!(
            !parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span() == span(&fixture, full))
        );
    }
    let duplicate =
        "type Duplicate = { repeated: string; unique: boolean } & { repeated: number };";
    let text = format!("{healthy}\n{duplicate}\n");
    let tree = control_tree(text.as_bytes());
    assert!(!tree.root_node().has_error());
    for property in ["repeated: string", "repeated: number"] {
        let property = node(&tree, written_range(&text, property), "property_signature");
        assert_eq!(
            property.child_by_field_name("name").unwrap().kind(),
            "property_identifier"
        );
    }
    let selected = control_case("src/duplicate-intersections.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "repeated")
    );
    for property in ["repeated: string", "repeated: number"] {
        let full = written_range(&text, property);
        assert!(
            !parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span() == span(&fixture, full)),
            "duplicates are refused before materialization"
        );
    }
    control_property(
        &fixture,
        &parsed,
        &output,
        &text,
        "Duplicate",
        duplicate,
        "unique",
        "unique: boolean",
        false,
    );
    let escaped = r"type Escaped = { foo: string; unrelated: boolean } & { f\u006fo: number };";
    let text = format!("{healthy}\n{escaped}\n");
    let tree = control_tree(text.as_bytes());
    assert!(!tree.root_node().has_error());
    for property in ["foo: string", "unrelated: boolean", r"f\u006fo: number"] {
        let property = node(&tree, written_range(&text, property), "property_signature");
        assert_eq!(
            property.child_by_field_name("name").unwrap().kind(),
            "property_identifier"
        );
    }
    assert_eq!(
        rootlight_adapter_sdk::canonical_ecmascript_identifier(r"f\u006fo", 32).as_deref(),
        Some("foo")
    );
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    let alias = written_range(&text, escaped);
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field
                && entity.evidence.source.as_ref().is_some_and(|source| source
                    .span()
                    .start_byte()
                    >= u64::try_from(alias.0).unwrap()
                    && source.span().end_byte() <= u64::try_from(alias.1).unwrap())),
        "an escaped spelling makes ordinary-name uniqueness unproved alias-wide"
    );
    assert!(
        !parsed
            .facts()
            .iter()
            .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span().start_byte() >= u64::try_from(alias.0).unwrap()
                && fact.span().end_byte() <= u64::try_from(alias.1).unwrap())
    );
    control_property(
        &fixture,
        &parsed,
        &output,
        &text,
        "Healthy",
        healthy,
        "retained",
        "retained: number",
        false,
    );
    let text = format!("{healthy}\ntype Broken = {{ hidden: string }} & {{ missing: ; }};\n");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    assert!(control_tree(text.as_bytes()).root_node().has_error());
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "hidden")
    );
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.reason == SkippedRegionReason::ParseError)
    );
    control_property(
        &fixture,
        &parsed,
        &output,
        &text,
        "Healthy",
        healthy,
        "retained",
        "retained: number",
        false,
    );
}

pub(super) fn union_fields(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    owner: (&str, &str),
    sites: &[(&str, &str)],
    utf16: bool,
) -> Vec<SymbolId> {
    let owner_full = written_range(text, owner.1);
    let owner_start = owner_full.0 + owner.1.find(owner.0).unwrap();
    let (owner_site, _) = definition(
        fixture,
        output,
        owner.0,
        EntityKind::TypeAlias,
        physical_range(text, (owner_start, owner_start + owner.0.len()), utf16),
        physical_range(text, owner_full, utf16),
    );
    assert_eq!(
        owner_site.syntax_kind,
        "typescript.type_identifier.definition"
    );
    let owners = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.type_alias.declaration"
                && fact.span() == span(fixture, physical_range(text, owner_full, utf16))
        })
        .collect::<Vec<_>>();
    assert_eq!(owners.len(), 1);
    let tree = control_tree(text.as_bytes());
    let mut branches = BTreeSet::new();
    let mut symbols = Vec::new();
    let mut definitions = BTreeSet::new();
    for (name, property) in sites {
        let full = written_range(text, property);
        let written = node(&tree, full, "property_signature");
        let body = written.parent().unwrap();
        assert_eq!(body.kind(), "object_type");
        let body_span = span(
            fixture,
            physical_range(text, (body.start_byte(), body.end_byte()), utf16),
        );
        let branch_owner = output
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
                        .is_some_and(|source| source.span() == body_span)
            })
            .collect::<Vec<_>>();
        let [branch] = branch_owner.as_slice() else {
            panic!("one exact written branch for {property}");
        };
        branches.insert(branch.id);
        let body_fact = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Signature
                    && fact.syntax_kind().as_str() == "typescript.source_type_shape.signature"
                    && fact.span() == body_span
            })
            .collect::<Vec<_>>();
        assert_eq!(body_fact.len(), 1);
        let name_start = full.0 + property.find(*name).unwrap();
        let name_range = physical_range(text, (name_start, name_start + name.len()), utf16);
        let full = physical_range(text, full, utf16);
        let declarations = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.source_shape_field.declaration"
                    && fact.span() == span(fixture, full)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            declarations.len(),
            1,
            "one native declaration for {property}"
        );
        assert_eq!(declarations[0].parent(), Some(body_fact[0].local_id()));
        let names = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str()
                        == "typescript.source_shape.property_identifier.definition"
                    && fact.span() == span(fixture, name_range)
                    && fact.parent() == Some(declarations[0].local_id())
            })
            .collect::<Vec<_>>();
        assert_eq!(names.len(), 1);
        let occurrences = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span() == span(fixture, name_range)
            })
            .collect::<Vec<_>>();
        assert_eq!(occurrences.len(), 1);
        let site = occurrences[0];
        assert!(definitions.insert(site.id));
        source(&site.source, fixture, name_range);
        source(site.evidence.source.as_ref().unwrap(), fixture, full);
        assert_eq!(
            site.syntax_kind,
            "typescript.source_shape.property_identifier.definition"
        );
        assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
        assert_eq!(site.enclosing, Some(branch.id));
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("each written union property resolves to its Field")
        };
        let entities = output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.id == symbol)
            .collect::<Vec<_>>();
        assert_eq!(entities.len(), 1);
        let field = entities[0];
        assert_eq!(field.kind, EntityKind::Field);
        assert_eq!(field.language, "typescript");
        assert_eq!(field.canonical_name, *name);
        assert_eq!(field.container, Some(ContainerRef::Entity(branch.id)));
        source(field.evidence.source.as_ref().unwrap(), fixture, full);
        let edges = output
            .document()
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(branch.id)
                    && edge.object == RelationEndpoint::Entity(symbol)
                    && edge
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|at| at.span() == span(fixture, full))
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), 1, "one native Contains per written property");
        source(edges[0].evidence.source.as_ref().unwrap(), fixture, full);
        assert!(
            !symbols.contains(&symbol),
            "each written branch has a distinct field identity"
        );
        symbols.push(symbol);
    }
    let distinct = symbols.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && matches!(entity.container, Some(ContainerRef::Entity(branch)) if branches.contains(&branch))
            })
            .count(),
        distinct.len()
    );
    assert_eq!(
        output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site
                        .enclosing
                        .is_some_and(|owner| branches.contains(&owner))
                    && site.syntax_kind == "typescript.source_shape.property_identifier.definition"
            })
            .count(),
        sites.len()
    );
    symbols
}

#[test]
fn union_fields_retain_repeated_sites_and_stable_owner_name_identities() {
    let shape = "type Shape<T> = | { readonly kind: 'one'; item?: T; first: string } | { kind: 'two'; item: T; second: number } | { kind: 'three'; item: Array<T> };";
    let sites = [
        ("kind", "readonly kind: 'one'"),
        ("item", "item?: T"),
        ("first", "first: string"),
        ("kind", "kind: 'two'"),
        ("item", "item: T"),
        ("second", "second: number"),
        ("kind", "kind: 'three'"),
        ("item", "item: Array<T>"),
    ];
    let other = "type Other = { kind: 'other' } | { kind: 'last' };";
    let other_sites = [("kind", "kind: 'other'"), ("kind", "kind: 'last'")];
    let simple = "type Union = { hidden: string } | null;";
    for path in ["src/union-fields.ts", "src/union-fields.tsx"] {
        let selected = control_case(path);
        let text = format!("export {shape}\n{other}\n{simple}\n");
        let tree = control_tree(text.as_bytes());
        assert!(!tree.root_node().has_error());
        for (_, property) in sites.iter().chain(other_sites.iter()) {
            let property = node(&tree, written_range(&text, property), "property_signature");
            assert_eq!(
                property.child_by_field_name("name").unwrap().kind(),
                "property_identifier"
            );
            let mut current = property.parent().unwrap();
            assert_eq!(current.kind(), "object_type");
            let mut hops = 0;
            while let Some(parent) = current
                .parent()
                .filter(|parent| parent.kind() == "union_type")
            {
                current = parent;
                hops += 1;
            }
            assert!(hops > 0);
            let alias = current.parent().unwrap();
            assert_eq!(alias.kind(), "type_alias_declaration");
            assert_eq!(alias.child_by_field_name("value"), Some(current));
        }
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
        union_fields(
            &fixture,
            &parsed,
            &output,
            &text,
            ("Union", simple),
            &[("hidden", "hidden: string")],
            false,
        );
        let original = union_fields(
            &fixture,
            &parsed,
            &output,
            &text,
            ("Shape", shape),
            &sites,
            false,
        );
        let unrelated = union_fields(
            &fixture,
            &parsed,
            &output,
            &text,
            ("Other", other),
            &other_sites,
            false,
        );
        assert!(
            original.iter().all(|symbol| !unrelated.contains(symbol)),
            "same names under different actual Aliases stay distinct"
        );
        let changed_shape = shape.replace("first: string", "first: boolean");
        let changed_sites = sites.map(|site| {
            if site.0 == "first" {
                ("first", "first: boolean")
            } else {
                site
            }
        });
        let changed_text =
            format!("// \u{394}\u{1f642}\nexport {changed_shape}\n{other}\n{simple}\n");
        let changed = Fixture::new(selected, changed_text.as_bytes());
        let (parsed, output) = control_frame(&changed, selected, EncodingId::utf8());
        assert_eq!(
            union_fields(
                &changed,
                &parsed,
                &output,
                &changed_text,
                ("Shape", &changed_shape),
                &changed_sites,
                false
            ),
            original,
            "source offsets and property type edits do not enter Field identity"
        );
    }
}

#[test]
fn union_fields_refuse_crossed_wrappers_same_body_duplicates_and_escapes() {
    let healthy = "type Healthy = { retained: number };";
    for (refused, wrapper, recovery, opaque_members) in [
        (
            "type Mixed = ({ hidden: string } | null) & Healthy;",
            "parenthesized_type",
            false,
            0,
        ),
        (
            "type Mixed = Healthy & { hidden: string } | null;",
            "intersection_type",
            false,
            1,
        ),
        (
            "type Wrapped = ({ hidden: string } | null);",
            "parenthesized_type",
            false,
            0,
        ),
        (
            "type Conditional<T> = T extends string ? { hidden: string } | null : never;",
            "conditional_type",
            false,
            1,
        ),
        (
            "type Argument = Array<{ hidden: string } | null>;",
            "type_arguments",
            false,
            1,
        ),
        (
            "type Nested = { wrapper: { hidden: string } | null };",
            "type_annotation",
            false,
            1,
        ),
        (
            "declare const value: { hidden: string } | null;",
            "type_annotation",
            false,
            1,
        ),
        (
            "type Broken = { hidden: string } | { missing: ; };",
            "",
            true,
            0,
        ),
    ] {
        let text = format!("{healthy}\n{refused}\n");
        let tree = control_tree(text.as_bytes());
        assert_eq!(tree.root_node().has_error(), recovery);
        if !recovery {
            let property = node(
                &tree,
                written_range(&text, "hidden: string"),
                "property_signature",
            );
            let mut current = property.parent().unwrap();
            assert_eq!(current.kind(), "object_type");
            while let Some(parent) = current
                .parent()
                .filter(|parent| parent.kind() == "union_type")
            {
                current = parent;
            }
            assert_eq!(current.parent().unwrap().kind(), wrapper);
        }
        let selected = control_case("src/refused-unions.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
        control_property(
            &fixture,
            &parsed,
            &output,
            &text,
            "Healthy",
            healthy,
            "retained",
            "retained: number",
            false,
        );
        let full = written_range(&text, "hidden: string");
        assert!(
            !parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span() == span(&fixture, full))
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
    let duplicate = "type Duplicate = { repeated: string; repeated: number; unique: boolean } | { repeated: Date };";
    let selected = control_case("src/duplicate-unions.ts");
    let fixture = Fixture::new(selected, duplicate.as_bytes());
    let tree = control_tree(duplicate.as_bytes());
    assert!(!tree.root_node().has_error());
    for property in ["repeated: string", "repeated: number", "repeated: Date"] {
        assert_eq!(
            node(
                &tree,
                written_range(duplicate, property),
                "property_signature"
            )
            .child_by_field_name("name")
            .unwrap()
            .kind(),
            "property_identifier"
        );
    }
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "repeated")
    );
    for property in ["repeated: string", "repeated: number", "repeated: Date"] {
        assert!(
            !parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                    && fact.span() == span(&fixture, written_range(duplicate, property)))
        );
    }
    control_property(
        &fixture,
        &parsed,
        &output,
        duplicate,
        "Duplicate",
        duplicate,
        "unique",
        "unique: boolean",
        false,
    );

    let escaped = r"type Escaped = { foo: string; unrelated: boolean } | { f\u006fo: number };";
    let tree = control_tree(escaped.as_bytes());
    assert!(!tree.root_node().has_error());
    for property in ["foo: string", "unrelated: boolean", r"f\u006fo: number"] {
        assert_eq!(
            node(
                &tree,
                written_range(escaped, property),
                "property_signature"
            )
            .child_by_field_name("name")
            .unwrap()
            .kind(),
            "property_identifier"
        );
    }
    assert_eq!(
        rootlight_adapter_sdk::canonical_ecmascript_identifier(r"f\u006fo", 32).as_deref(),
        Some("foo")
    );
    let fixture = Fixture::new(selected, escaped.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected, EncodingId::utf8());
    assert!(
        !parsed
            .facts()
            .iter()
            .any(|fact| fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration")
    );
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field)
    );
}
