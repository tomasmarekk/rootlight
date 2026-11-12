//! Source-written intersection properties retain their named TypeAlias owner.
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
    include_bytes!("../fixtures/typescript_intersection_type_properties/types.ts");
const ALIAS: (usize, usize) = (1669, 1775);
const ALIAS_NAME: (usize, usize) = (1674, 1689);
const BODY: (usize, usize) = (1742, 1775);
const MEMBER: (usize, usize) = (1747, 1772);
const MEMBER_NAME: (usize, usize) = (1747, 1762);
const INTERSECTION: (usize, usize) = (1692, 1775);

fn case() -> LanguageCase {
    LanguageCase {
        path: "packages/compiler-sfc/src/types.ts",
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
    assert_eq!(
        parsed.report().coverage().status(),
        CoverageStatus::Complete
    );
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
fn original_binding_metadata_owns_its_written_intersection_property() {
    assert_eq!(ORIGINAL.len(), 1_777);
    assert_eq!(
        ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
        69
    );
    assert_eq!(&ORIGINAL[ALIAS_NAME.0..ALIAS_NAME.1], b"BindingMetadata");
    assert_eq!(&ORIGINAL[MEMBER.0..MEMBER.1], b"__isScriptSetup?: boolean");
    assert_eq!(&ORIGINAL[MEMBER_NAME.0..MEMBER_NAME.1], b"__isScriptSetup");

    let tree = direct_tree();
    let alias = node(&tree, ALIAS, "type_alias_declaration");
    let alias_name = node(&tree, ALIAS_NAME, "type_identifier");
    let intersection = node(&tree, INTERSECTION, "intersection_type");
    let body = node(&tree, BODY, "object_type");
    let property = node(&tree, MEMBER, "property_signature");
    let property_name = node(&tree, MEMBER_NAME, "property_identifier");
    let export = alias.parent().unwrap();
    assert_eq!(export.kind(), "export_statement");
    assert_eq!(export.parent(), Some(tree.root_node()));
    assert_eq!(alias.child_by_field_name("name"), Some(alias_name));
    assert_eq!(alias.child_by_field_name("value"), Some(intersection));
    assert_eq!(intersection.parent(), Some(alias));
    assert_eq!(intersection.named_child_count(), 2);
    assert_eq!(intersection.named_child(0).unwrap().kind(), "object_type");
    assert_eq!(intersection.named_child(1), Some(body));
    assert_eq!(body.parent(), Some(intersection));
    assert_eq!(property.parent(), Some(body));
    assert_eq!(property.child_by_field_name("name"), Some(property_name));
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
    let alias_names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.type_identifier.definition"
                && fact.span() == span(&fixture, ALIAS_NAME)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        alias_names.len(),
        1,
        "existing exact native TypeAlias name Definition"
    );
    assert_eq!(
        alias_names[0].parent(),
        Some(alias_declarations[0].local_id())
    );
    let (alias_site, alias_entity) = definition(
        &fixture,
        &output,
        "BindingMetadata",
        EntityKind::TypeAlias,
        ALIAS_NAME,
        ALIAS,
    );
    assert_eq!(
        alias_site.syntax_kind,
        "typescript.type_identifier.definition"
    );
    source(
        alias_site.evidence.source.as_ref().unwrap(),
        &fixture,
        ALIAS,
    );
    owned(&fixture, &output, alias_site, alias_entity, module, ALIAS);

    let (field_site, field) = definition(
        &fixture,
        &output,
        "__isScriptSetup",
        EntityKind::Field,
        MEMBER_NAME,
        MEMBER,
    );
    assert_eq!(
        field_site.syntax_kind,
        "typescript.type_alias.property_identifier.definition"
    );
    source(
        field_site.evidence.source.as_ref().unwrap(),
        &fixture,
        MEMBER,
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
