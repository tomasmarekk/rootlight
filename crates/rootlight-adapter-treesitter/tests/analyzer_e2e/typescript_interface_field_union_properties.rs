//! Union-operand properties retain the actual Interface Field as their owner.
//! The whole-file carrier and legacy fields precede the first missing property.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind, OccurrenceRecord};
use std::{
    collections::BTreeSet,
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

const BYTES: &[u8] = include_bytes!(
    "../fixtures/typescript_interface_field_union_properties/types/built-in-components.d.ts"
);
const PATH: &str = "types/built-in-components.d.ts";
const INTERFACE: (usize, usize) = (105, 1256);
const INTERFACE_NAME: (usize, usize) = (115, 130);
const DURATION: (usize, usize) = (271, 373);
const DURATION_NAME: (usize, usize) = (271, 279);
type PropertyCase = (&'static str, (usize, usize), (usize, usize), &'static str);
const PROPERTIES: &[PropertyCase] = &[
    ("enter", (328, 333), (328, 341), "enter: number"),
    ("leave", (351, 356), (351, 364), "leave: number"),
];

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

fn independent_geometry(tree: &Tree) {
    assert_eq!(BYTES.len(), 1764);
    assert_eq!(BYTES.windows(2).filter(|pair| *pair == b"\r\n").count(), 63);
    let interface = node(tree, INTERFACE, "interface_declaration");
    let interface_name = node(tree, INTERFACE_NAME, "type_identifier");
    let body = node(tree, (131, 1256), "interface_body");
    assert_eq!(interface.child_by_field_name("name"), Some(interface_name));
    assert_eq!(interface.child_by_field_name("body"), Some(body));
    assert_eq!(&BYTES[interface_name.byte_range()], b"TransitionProps");
    assert!(interface.child_by_field_name("type_parameters").is_none());
    let export = interface.parent().unwrap();
    assert_eq!(export.kind(), "export_statement");
    assert_eq!(export.child_by_field_name("declaration"), Some(interface));
    assert_eq!(export.parent(), Some(tree.root_node()));
    let outer = node(tree, DURATION, "property_signature");
    let outer_name = node(tree, DURATION_NAME, "property_identifier");
    let annotation = node(tree, (280, 373), "type_annotation");
    assert_eq!(outer.parent(), Some(body));
    assert_eq!(outer.child_by_field_name("name"), Some(outer_name));
    assert_eq!(outer.child_by_field_name("type"), Some(annotation));
    assert_eq!(&BYTES[outer_name.byte_range()], b"duration");
    assert_eq!(&BYTES[279..280], b"?");
    assert_eq!(&BYTES[280..287], b":\r\n    ");
    let union = node(tree, (287, 373), "union_type");
    let left = node(tree, (287, 309), "union_type");
    let leading = node(tree, (287, 295), "union_type");
    let number = node(tree, (289, 295), "predefined_type");
    let string = node(tree, (303, 309), "predefined_type");
    let object = node(tree, (317, 373), "object_type");
    assert_eq!(annotation.named_child_count(), 1);
    assert_eq!(annotation.named_child(0), Some(union));
    assert_eq!(union.parent(), Some(annotation));
    assert_eq!(union.named_child_count(), 2);
    assert_eq!(union.named_child(0), Some(left));
    assert_eq!(union.named_child(1), Some(object));
    assert_eq!(left.named_child_count(), 2);
    assert_eq!(left.named_child(0), Some(leading));
    assert_eq!(left.named_child(1), Some(string));
    assert_eq!(leading.named_child_count(), 1);
    assert_eq!(leading.named_child(0), Some(number));
    assert_eq!(&BYTES[287..288], b"|");
    assert_eq!(&BYTES[number.byte_range()], b"number");
    assert_eq!(&BYTES[string.byte_range()], b"string");
    assert_eq!(object.named_child_count(), 2);
    for (index, &(name, name_range, full, written)) in PROPERTIES.iter().enumerate() {
        let property = node(tree, full, "property_signature");
        let identifier = node(tree, name_range, "property_identifier");
        assert_eq!(property.parent(), Some(object));
        assert_eq!(
            object.named_child(u32::try_from(index).unwrap()),
            Some(property)
        );
        assert_eq!(property.child_by_field_name("name"), Some(identifier));
        assert_eq!(&BYTES[identifier.byte_range()], name.as_bytes());
        assert_eq!(&BYTES[property.byte_range()], written.as_bytes());
    }
    let alias = node(tree, (1336, 1438), "type_alias_declaration");
    let alias_name = node(tree, (1341, 1361), "type_identifier");
    let legacy_body = node(tree, (1396, 1438), "object_type");
    assert_eq!(alias.child_by_field_name("name"), Some(alias_name));
    assert_eq!(&BYTES[alias_name.byte_range()], b"TransitionGroupProps");
    let value = alias.child_by_field_name("value").unwrap();
    assert_eq!(value.kind(), "intersection_type");
    assert_eq!(legacy_body.parent(), Some(value));
    for (name, name_range, full, written) in [
        ("tag", (1401, 1404), (1401, 1413), "tag?: string"),
        (
            "moveClass",
            (1417, 1426),
            (1417, 1435),
            "moveClass?: string",
        ),
    ] {
        let field = node(tree, full, "property_signature");
        let identifier = node(tree, name_range, "property_identifier");
        assert_eq!(field.parent(), Some(legacy_body));
        assert_eq!(field.child_by_field_name("name"), Some(identifier));
        assert_eq!(&BYTES[identifier.byte_range()], name.as_bytes());
        assert_eq!(&BYTES[field.byte_range()], written.as_bytes());
    }
}

fn own_name(
    fixture: &Fixture,
    parsed: &ParseOutput,
    declaration: &SyntaxFact,
    label: &str,
    name_range: (usize, usize),
) {
    let name = native_fact(
        fixture,
        parsed,
        SyntaxFactKind::Occurrence,
        label,
        name_range,
    );
    assert_eq!(name.parent(), Some(declaration.local_id()));
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.parent() == Some(declaration.local_id())
                    && fact.syntax_kind().as_str().ends_with(".definition")
            })
            .count(),
        1,
        "one actual own native Definition"
    );
}

#[test]
fn whole_original_union_operands_keep_written_properties_under_interface_field() {
    let tree = direct_tree();
    independent_geometry(&tree);
    let fixture = Fixture::new(case(), BYTES);
    let (parsed, output) = frame(&fixture);
    imports(&tree, &fixture, &parsed, &output);
    let modules = output
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Module
                && entity.evidence.source.as_ref() == Some(&fixture.source)
        })
        .collect::<Vec<_>>();
    assert_eq!(modules.len(), 1, "one actual whole-file Module");
    let module = modules[0];
    assert_eq!(module.language, "typescript");
    assert_eq!(
        module.container,
        Some(ContainerRef::File(fixture.source.span().file()))
    );
    let native_interface = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.interface.declaration",
        INTERFACE,
    );
    rooted_native(&fixture, &parsed, native_interface);
    own_name(
        &fixture,
        &parsed,
        native_interface,
        "typescript.type_identifier.definition",
        INTERFACE_NAME,
    );
    let (interface_site, interface) = definition(
        &fixture,
        &output,
        "TransitionProps",
        EntityKind::Interface,
        INTERFACE_NAME,
        INTERFACE,
    );
    assert_eq!(
        interface_site.syntax_kind,
        "typescript.type_identifier.definition"
    );
    owned(
        &fixture,
        &output,
        interface_site,
        interface,
        module.id,
        INTERFACE,
    );
    rooted_entity(&fixture, &output, interface);
    let native_duration = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.field.declaration",
        DURATION,
    );
    assert_eq!(native_duration.parent(), Some(native_interface.local_id()));
    let ancestry = rooted_native(&fixture, &parsed, native_duration);
    assert!(ancestry.contains(&native_interface.local_id()));
    own_name(
        &fixture,
        &parsed,
        native_duration,
        "typescript.property_identifier.definition",
        DURATION_NAME,
    );
    let (duration_site, duration) = definition(
        &fixture,
        &output,
        "duration",
        EntityKind::Field,
        DURATION_NAME,
        DURATION,
    );
    assert_eq!(
        duration_site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    owned(
        &fixture,
        &output,
        duration_site,
        duration,
        interface.id,
        DURATION,
    );
    rooted_entity(&fixture, &output, duration);
    assert_ne!(duration.id, interface.id);
    let native_alias = native_fact(
        &fixture,
        &parsed,
        SyntaxFactKind::Declaration,
        "typescript.type_alias.declaration",
        (1336, 1438),
    );
    rooted_native(&fixture, &parsed, native_alias);
    own_name(
        &fixture,
        &parsed,
        native_alias,
        "typescript.type_identifier.definition",
        (1341, 1361),
    );
    let (alias_site, alias) = definition(
        &fixture,
        &output,
        "TransitionGroupProps",
        EntityKind::TypeAlias,
        (1341, 1361),
        (1336, 1438),
    );
    assert_eq!(
        alias_site.syntax_kind,
        "typescript.type_identifier.definition"
    );
    owned(
        &fixture,
        &output,
        alias_site,
        alias,
        module.id,
        (1336, 1438),
    );
    rooted_entity(&fixture, &output, alias);
    let mut fields = BTreeSet::from([duration.id]);
    let mut definitions = BTreeSet::from([duration_site.id]);
    for (name, name_range, full) in [
        ("tag", (1401, 1404), (1401, 1413)),
        ("moveClass", (1417, 1426), (1417, 1435)),
    ] {
        let (site, field) =
            definition(&fixture, &output, name, EntityKind::Field, name_range, full);
        assert_eq!(
            site.syntax_kind,
            "typescript.type_alias.property_identifier.definition"
        );
        owned(&fixture, &output, site, field, alias.id, full);
        let declaration = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            full,
        );
        assert_eq!(declaration.parent(), Some(native_alias.local_id()));
        own_name(
            &fixture,
            &parsed,
            declaration,
            &site.syntax_kind,
            name_range,
        );
        assert!(fields.insert(field.id));
        assert!(definitions.insert(site.id));
    }
    no_field_callable_signature(&output, &fields);
    assert_eq!(fields.len(), 3);
    assert_eq!(definitions.len(), 3);
    // Every actual carrier and both legacy fields precede the first missing Field.
    for &(name, name_range, full, _) in PROPERTIES {
        let (site, field) =
            definition(&fixture, &output, name, EntityKind::Field, name_range, full);
        owned(&fixture, &output, site, field, duration.id, full);
        rooted_entity(&fixture, &output, field);
        let declaration = native_fact(
            &fixture,
            &parsed,
            SyntaxFactKind::Declaration,
            "typescript.field.declaration",
            full,
        );
        assert_eq!(declaration.parent(), Some(native_duration.local_id()));
        own_name(
            &fixture,
            &parsed,
            declaration,
            &site.syntax_kind,
            name_range,
        );
        let ancestry = rooted_native(&fixture, &parsed, declaration);
        assert!(ancestry.contains(&native_duration.local_id()));
        assert!(ancestry.contains(&native_interface.local_id()));
        assert!(
            fields.insert(field.id),
            "written Field identities stay distinct"
        );
        assert!(definitions.insert(site.id));
    }
    assert_eq!(fields.len(), 5);
    assert_eq!(definitions.len(), 5);
    no_field_callable_signature(&output, &fields);
}

struct WrittenField<'a> {
    interface_name: &'a str,
    interface_text: &'a str,
    outer_name: &'a str,
    outer_text: &'a str,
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
    let raw_start = if text.starts_with('\u{feff}') { 3 } else { 0 };
    assert_eq!(
        (tree.root_node().start_byte(), tree.root_node().end_byte()),
        (raw_start, text.len())
    );
    tree
}

fn control_field(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    text: &str,
    expected: &WrittenField<'_>,
    utf16: bool,
) -> SymbolId {
    let full = written_range(text, expected.interface_text);
    let start = full.0
        + expected
            .interface_text
            .find(expected.interface_name)
            .unwrap();
    let (_, interface) = definition(
        fixture,
        output,
        expected.interface_name,
        EntityKind::Interface,
        physical_range(text, (start, start + expected.interface_name.len()), utf16),
        physical_range(text, full, utf16),
    );
    let outer = written_range(text, expected.outer_text);
    let start = outer.0 + expected.outer_text.find(expected.outer_name).unwrap();
    let outer_full = physical_range(text, outer, utf16);
    let (site, owner) = definition(
        fixture,
        output,
        expected.outer_name,
        EntityKind::Field,
        physical_range(text, (start, start + expected.outer_name.len()), utf16),
        outer_full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.property_identifier.definition"
    );
    owned(fixture, output, site, owner, interface.id, outer_full);
    let property = written_range(text, expected.property_text);
    let start = property.0 + expected.property_text.find(expected.name).unwrap();
    let full = physical_range(text, property, utf16);
    let name = physical_range(text, (start, start + expected.name.len()), utf16);
    let (site, field) = definition(
        fixture,
        output,
        expected.name,
        EntityKind::Field,
        name,
        full,
    );
    assert_eq!(
        site.syntax_kind,
        "typescript.interface_field.property_identifier.definition"
    );
    owned(fixture, output, site, field, owner.id, full);
    let parents = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(fixture, outer_full)
        })
        .collect::<Vec<_>>();
    assert_eq!(parents.len(), 1);
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(fixture, full)
                && fact.parent() == Some(parents[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(declarations.len(), 1);
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == site.syntax_kind
                && fact.span() == span(fixture, name)
                && fact.parent() == Some(declarations[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 1);
    field.id
}

#[test]
fn interface_field_unions_keep_actual_written_owners() {
    let first = "interface First<T> { readonly options?: | number | { readonly same?: T; first: string } | { second: boolean }; direct: { legacy: number }; array: { item: number }[]; callback: () => { result: number }; opaque: Box<{ shadow: string }> | { visible: number } }";
    let second = "interface Second { options: null | { same: number } }";
    for path in [
        "src/interface-field-unions.ts",
        "src/interface-field-unions.tsx",
    ] {
        let mut baseline = None;
        for prefix in ["", "\u{feff}// \u{394}\u{1f642}\r\n"] {
            for number in ["number", "unknown"] {
                let second = second.replace("same: number", &format!("same: {number}"));
                let second_outer = format!("options: null | {{ same: {number} }}");
                let second_property = format!("same: {number}");
                let text = format!("{prefix}{first}\n{second}\n");
                let tree = control_tree(&text, path.ends_with(".tsx"));
                assert!(!tree.root_node().has_error());
                let selected = control_case(path);
                let fixture = Fixture::new(selected, text.as_bytes());
                let (parsed, output) = control_frame(&fixture, selected);
                let roots = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Root && fact.span() == fixture.source.span()
                    })
                    .collect::<Vec<_>>();
                let modules = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Module
                            && fact.span() == fixture.source.span()
                    })
                    .collect::<Vec<_>>();
                assert_eq!(roots.len(), 1);
                assert_eq!(modules.len(), 1);
                assert_eq!(roots[0].parent(), None);
                assert_eq!(modules[0].parent(), Some(roots[0].local_id()));
                let mut fields = Vec::new();
                for expected in [
                    WrittenField {
                        interface_name: "First",
                        interface_text: first,
                        outer_name: "options",
                        outer_text: "readonly options?: | number | { readonly same?: T; first: string } | { second: boolean }",
                        name: "same",
                        property_text: "readonly same?: T",
                    },
                    WrittenField {
                        interface_name: "First",
                        interface_text: first,
                        outer_name: "options",
                        outer_text: "readonly options?: | number | { readonly same?: T; first: string } | { second: boolean }",
                        name: "first",
                        property_text: "first: string",
                    },
                    WrittenField {
                        interface_name: "First",
                        interface_text: first,
                        outer_name: "options",
                        outer_text: "readonly options?: | number | { readonly same?: T; first: string } | { second: boolean }",
                        name: "second",
                        property_text: "second: boolean",
                    },
                    WrittenField {
                        interface_name: "First",
                        interface_text: first,
                        outer_name: "direct",
                        outer_text: "direct: { legacy: number }",
                        name: "legacy",
                        property_text: "legacy: number",
                    },
                    WrittenField {
                        interface_name: "First",
                        interface_text: first,
                        outer_name: "array",
                        outer_text: "array: { item: number }[]",
                        name: "item",
                        property_text: "item: number",
                    },
                    WrittenField {
                        interface_name: "First",
                        interface_text: first,
                        outer_name: "opaque",
                        outer_text: "opaque: Box<{ shadow: string }> | { visible: number }",
                        name: "visible",
                        property_text: "visible: number",
                    },
                    WrittenField {
                        interface_name: "Second",
                        interface_text: &second,
                        outer_name: "options",
                        outer_text: &second_outer,
                        name: "same",
                        property_text: &second_property,
                    },
                ] {
                    fields.push(control_field(
                        &fixture, &parsed, &output, &text, &expected, false,
                    ));
                    let inner = node(
                        &tree,
                        written_range(&text, expected.property_text),
                        "property_signature",
                    );
                    let object = inner.parent().unwrap();
                    if object
                        .parent()
                        .is_some_and(|parent| parent.kind() == "union_type")
                    {
                        let mut value = object;
                        while let Some(parent) = value
                            .parent()
                            .filter(|parent| parent.kind() == "union_type")
                        {
                            let range = (parent.start_byte(), parent.end_byte());
                            assert!(
                                !parsed
                                    .facts()
                                    .iter()
                                    .any(|fact| fact.kind() == SyntaxFactKind::Scope
                                        && fact.span() == span(&fixture, range))
                            );
                            assert!(!output.document().entities.iter().any(|record| {
                                record
                                    .evidence
                                    .source
                                    .as_ref()
                                    .is_some_and(|source| source.span() == span(&fixture, range))
                            }));
                            value = parent;
                        }
                        let annotation = value.parent().unwrap();
                        assert_eq!(annotation.kind(), "type_annotation");
                        let outer = node(
                            &tree,
                            written_range(&text, expected.outer_text),
                            "property_signature",
                        );
                        assert_eq!(outer.child_by_field_name("type"), Some(annotation));
                        let range = (object.start_byte(), object.end_byte());
                        assert!(
                            !parsed
                                .facts()
                                .iter()
                                .any(|fact| fact.kind() == SyntaxFactKind::Scope
                                    && fact.span() == span(&fixture, range))
                        );
                        assert!(!output.document().entities.iter().any(|record| {
                            record
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span() == span(&fixture, range))
                        }));
                    }
                }
                let interface_full = written_range(&text, first);
                let (_, interface) = definition(
                    &fixture,
                    &output,
                    "First",
                    EntityKind::Interface,
                    (interface_full.0 + 10, interface_full.0 + 15),
                    interface_full,
                );
                let outer_full = written_range(&text, "callback: () => { result: number }");
                let (site, outer) = definition(
                    &fixture,
                    &output,
                    "callback",
                    EntityKind::Field,
                    (outer_full.0, outer_full.0 + 8),
                    outer_full,
                );
                assert_eq!(
                    site.syntax_kind,
                    "typescript.property_identifier.definition"
                );
                owned(&fixture, &output, site, outer, interface.id, outer_full);
                let full = written_range(&text, "result: number");
                let (site, field) = definition(
                    &fixture,
                    &output,
                    "result",
                    EntityKind::Field,
                    (full.0, full.0 + 6),
                    full,
                );
                assert_eq!(
                    site.syntax_kind,
                    "typescript.interface_field.property_identifier.definition"
                );
                owned(&fixture, &output, site, field, outer.id, full);
                let native_outer = native_fact(
                    &fixture,
                    &parsed,
                    SyntaxFactKind::Declaration,
                    "typescript.field.declaration",
                    outer_full,
                );
                let scope = native_fact(
                    &fixture,
                    &parsed,
                    SyntaxFactKind::Scope,
                    "typescript.lambda.scope",
                    written_range(&text, "() => { result: number }"),
                );
                assert_eq!(scope.parent(), Some(native_outer.local_id()));
                let native_inner = native_fact(
                    &fixture,
                    &parsed,
                    SyntaxFactKind::Declaration,
                    "typescript.field.declaration",
                    full,
                );
                assert_eq!(native_inner.parent(), Some(scope.local_id()));
                fields.push(field.id);
                assert_eq!(fields.iter().copied().collect::<BTreeSet<_>>().len(), 8);
                assert_ne!(
                    fields[0], fields[6],
                    "same spelling keeps its exact outer Field owner"
                );
                let all_fields = output
                    .document()
                    .entities
                    .iter()
                    .filter(|record| record.kind == EntityKind::Field)
                    .map(|record| record.id)
                    .collect::<BTreeSet<_>>();
                no_field_callable_signature(&output, &all_fields);
                super::typescript_source_type_shapes::assert_opaque_members(
                    &fixture, &parsed, &output, "shadow", 1,
                );
                if let Some(previous) = &baseline {
                    assert_eq!(
                        &fields, previous,
                        "offset and type spelling do not replace written identities"
                    );
                } else {
                    baseline = Some(fields);
                }
            }
        }
    }
}

fn refused_union_annotations() {
    for (unsupported, opaque_members) in [
        ("interface Wrong { box: { hidden: string }[] | null }", 1),
        ("interface Wrong { box: ({ hidden: string } | null)[] }", 0),
        ("interface Wrong { box: ({ hidden: string }) | null }", 0),
        ("interface Wrong { box: ({ hidden: string } | null) }", 0),
        (
            "interface Wrong { box: readonly { hidden: string }[] | null }",
            0,
        ),
        ("interface Wrong { box: Box<{ hidden: string }> | null }", 1),
        ("interface Wrong { box: [{ hidden: string }] | null }", 1),
        (
            "interface Wrong { box: Base & ({ hidden: string } | null) }",
            0,
        ),
        (
            "interface Wrong { box: ({ hidden: string } & Base) | null }",
            0,
        ),
        (
            "interface Wrong { box: T extends U ? { hidden: string } | null : Other }",
            1,
        ),
        (
            "interface Wrong { box: () => { hidden: string } | null }",
            1,
        ),
        ("class Wrong { box: { hidden: string } | null }", 1),
        ("type Wrong = { box: { hidden: string } | null }", 1),
        (
            "interface Wrong { box: { hidden: string; hidden: number } | null }",
            0,
        ),
        (
            "interface Wrong { box: { hidden: string } | { hidden: number } }",
            0,
        ),
        (
            "interface Wrong { box: { hidden: string } | { \\u0068idden: number } }",
            0,
        ),
        (
            "interface Wrong { box: { hidden: string } | { \\u0078: number } }",
            0,
        ),
        (
            "interface Wrong { box: { hidden: string } | null; box: number }",
            0,
        ),
        (
            "interface Wrong { box: { hidden: string } | null; \\u0062ox: number }",
            0,
        ),
    ] {
        let healthy = "interface Neighbor { safe: string | { visible: boolean } }";
        let text = format!("{unsupported}\n{healthy}\n");
        let tree = control_tree(&text, false);
        assert!(!tree.root_node().has_error(), "{unsupported}");
        let full = written_range(&text, "hidden: string");
        let property = node(&tree, full, "property_signature");
        assert_eq!(&text[property.byte_range()], "hidden: string");
        let selected = control_case("src/refused-interface-field-unions.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = control_frame(&fixture, selected);
        super::typescript_source_type_shapes::assert_opaque_members(
            &fixture,
            &parsed,
            &output,
            "hidden",
            opaque_members,
        );
        let name = (full.0, full.0 + "hidden".len());
        assert!(
            !output.document().occurrences.iter().any(|site| site.role
                == OccurrenceRole::Definition
                && site.source.span() == span(&fixture, name)
                && site.syntax_kind != "typescript.source_shape.property_identifier.definition"
                && matches!(site.target, OccurrenceTarget::Resolved { .. })),
            "{unsupported}"
        );
        control_field(
            &fixture,
            &parsed,
            &output,
            &text,
            &WrittenField {
                interface_name: "Neighbor",
                interface_text: healthy,
                outer_name: "safe",
                outer_text: "safe: string | { visible: boolean }",
                name: "visible",
                property_text: "visible: boolean",
            },
            false,
        );
    }
    let healthy = "interface Neighbor { safe: string | { visible: boolean } }";
    let text = format!("interface Broken {{ box: {{ hidden: string }} | ; }}\n{healthy}\n");
    let tree = control_tree(&text, false);
    assert!(tree.root_node().has_error());
    let selected = control_case("src/recovered-interface-field-unions.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|record| record.kind == EntityKind::Field && record.canonical_name == "hidden")
    );
    control_field(
        &fixture,
        &parsed,
        &output,
        &text,
        &WrittenField {
            interface_name: "Neighbor",
            interface_text: healthy,
            outer_name: "safe",
            outer_text: "safe: string | { visible: boolean }",
            name: "visible",
            property_text: "visible: boolean",
        },
        false,
    );
}

#[test]
fn interface_field_unions_refuse_unproved_shapes_and_owners() {
    use rootlight_adapter_sdk::{SyntaxFact, SyntaxKindLabel, testkit::MockParseProvider};
    refused_union_annotations();
    let text = "interface Owners { box: { inside: string } | null\nhealthy: number }";
    let selected = control_case("src/retained-interface-union-owner.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = control_frame(&fixture, selected);
    control_field(
        &fixture,
        &parsed,
        &output,
        text,
        &WrittenField {
            interface_name: "Owners",
            interface_text: text,
            outer_name: "box",
            outer_text: "box: { inside: string } | null",
            name: "inside",
            property_text: "inside: string",
        },
        false,
    );
    let outer_name = written_range(text, "box");
    let original = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.property_identifier.definition"
                && fact.span() == span(&fixture, outer_name)
        })
        .unwrap();
    let native = provider();
    let budget = limits();
    for mode in [
        "missing",
        "conflicting",
        "unavailable",
        "wrong-label",
        "wrong-owner-kind",
    ] {
        let mut facts = parsed.facts().to_vec();
        let replace = |source_span, label| {
            SyntaxFact::new(
                original.local_id(),
                original.parent(),
                original.kind(),
                source_span,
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
                facts.push(SyntaxFact::new(
                    id,
                    original.parent(),
                    original.kind(),
                    span(&fixture, written_range(text, "inside")),
                    original.depth(),
                    original.syntax_kind().clone(),
                ));
            }
            "unavailable" => {
                let full = (outer_name.1, outer_name.1 + 3);
                assert_eq!(&text[full.0..full.1], ": {");
                let replacement = replace(span(&fixture, full), original.syntax_kind().clone());
                assert!(
                    rootlight_adapter_sdk::structural_captured_name_for_fact(
                        "typescript",
                        &replacement,
                        &text[full.0..full.1],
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
                    SyntaxKindLabel::new("typescript.identifier.definition").unwrap(),
                );
            }
            "wrong-owner-kind" => {
                let owner = facts
                    .iter_mut()
                    .find(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == "typescript.interface.declaration"
                            && fact.span() == span(&fixture, (0, text.len()))
                    })
                    .unwrap();
                *owner = SyntaxFact::new(
                    owner.local_id(),
                    owner.parent(),
                    owner.kind(),
                    owner.span(),
                    owner.depth(),
                    SyntaxKindLabel::new("typescript.class.declaration").unwrap(),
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
        assert!(!refused.document().entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "inside"), "{mode}: unavailable outer cannot donate its Interface ancestor");
        assert!(
            !refused
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition
                    && site.source.span() == span(&fixture, written_range(text, "inside"))
                    && matches!(site.target, OccurrenceTarget::Resolved { .. })),
            "{mode}"
        );
        assert!(
            refused
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.source.span() == span(&fixture, written_range(text, "inside: string"))),
            "{mode}: withheld child remains accounted"
        );
        let (_, interface) = definition(
            &fixture,
            &refused,
            "Owners",
            if mode == "wrong-owner-kind" {
                EntityKind::Class
            } else {
                EntityKind::Interface
            },
            written_range(text, "Owners"),
            (0, text.len()),
        );
        if mode == "wrong-label" {
            let (site, owner) = definition(
                &fixture,
                &refused,
                "box",
                EntityKind::Field,
                outer_name,
                written_range(text, "box: { inside: string } | null"),
            );
            assert_eq!(site.syntax_kind, "typescript.identifier.definition");
            owned(
                &fixture,
                &refused,
                site,
                owner,
                interface.id,
                written_range(text, "box: { inside: string } | null"),
            );
        }
        let (site, healthy) = definition(
            &fixture,
            &refused,
            "healthy",
            EntityKind::Field,
            written_range(text, "healthy"),
            written_range(text, "healthy: number"),
        );
        owned(
            &fixture,
            &refused,
            site,
            healthy,
            interface.id,
            written_range(text, "healthy: number"),
        );
    }
}

#[test]
fn interface_field_unions_rebind_encoded_sources_at_exact_quota() {
    let interface =
        "interface Encoded<T> { box?: | null | { readonly \u{3bb}?: T; other: number } }";
    let text = format!("// \u{394}\u{1f642}\r\n{interface}\r\n");
    let expected = WrittenField {
        interface_name: "Encoded",
        interface_text: interface,
        outer_name: "box",
        outer_text: "box?: | null | { readonly \u{3bb}?: T; other: number }",
        name: "\u{3bb}",
        property_text: "readonly \u{3bb}?: T",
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
        let selected = control_case("src/encoded-interface-union-fields.ts");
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
