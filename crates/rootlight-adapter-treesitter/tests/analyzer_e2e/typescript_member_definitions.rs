//! Whole original Vue inputs distinguish written members from their type owners.
//! Independent native CST and existing owner proofs precede desired member facts;
//! a failing baseline records missing coverage without assuming a runtime value.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{
    ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind, NormalizedIrDocument,
};
use std::{
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

const OPTIONS: &[u8] = include_bytes!("../fixtures/typescript_signature_proof/options-test.ts");
const OPERATIONS: &[u8] = include_bytes!("../fixtures/typescript_type_headers/operations.ts");

#[derive(Clone, Copy)]
struct Site {
    name: &'static str,
    kind: EntityKind,
    full: (usize, usize),
    name_span: (usize, usize),
}

fn span(fixture: &Fixture, range: (usize, usize)) -> SourceSpan {
    SourceSpan::new(
        fixture.source.span().file(),
        u64::try_from(range.0).unwrap(),
        u64::try_from(range.1).unwrap(),
    )
    .unwrap()
}

fn assert_source(actual: &SourceRef, fixture: &Fixture, expected: SourceSpan) {
    assert_eq!(actual.span(), expected);
    assert_eq!(actual.repository(), fixture.source.repository());
    assert_eq!(actual.generation(), fixture.source.generation());
    assert_eq!(actual.content_hash(), fixture.source.content_hash());
}

fn ancestors(parsed: &ParseOutput, fact: &SyntaxFact) -> Vec<u64> {
    let mut result = Vec::new();
    let mut parent = fact.parent();
    while let Some(id) = parent {
        assert!(
            result.len() < 32 && !result.contains(&id),
            "bounded acyclic ancestry"
        );
        result.push(id);
        parent = parsed
            .facts()
            .iter()
            .find(|fact| fact.local_id() == id)
            .unwrap()
            .parent();
    }
    result
}

fn direct_tree(bytes: &[u8]) -> Tree {
    assert!(bytes.len() <= 64 * 1024);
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
        .expect("bounded independent native parse completes");
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, bytes.len()));
    assert!(
        !root.has_error() && !root.is_missing(),
        "whole original has a clean native tree"
    );
    tree
}

fn node<'a>(tree: &'a Tree, range: (usize, usize), kind: &str) -> Node<'a> {
    let node = tree
        .root_node()
        .named_descendant_for_byte_range(range.0, range.1)
        .unwrap();
    assert_eq!((node.start_byte(), node.end_byte()), range);
    assert_eq!(node.kind(), kind);
    node
}

fn frame(path: &'static str, bytes: &[u8]) -> (Fixture, ParseOutput, AnalysisOutput) {
    let case = LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    };
    let fixture = Fixture::new(case, bytes);
    assert_eq!(
        fs::read(fixture.temporary.path().join(path)).unwrap(),
        bytes
    );
    assert_eq!(fixture.snapshot.content(), bytes);
    let provider = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let limits = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case, &limits);
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let parsed = execute_parse(
        provider.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    let output = execute_analysis(
        &analyzer(&provider, case),
        &input,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    validate_ir_document(output.document(), limits.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(fixture.source.content_hash(), content_hash(bytes));
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    assert_eq!(output.document().files[0].content_hash, content_hash(bytes));
    (fixture, parsed, output)
}

fn definition<'a>(
    doc: &'a NormalizedIrDocument,
    fixture: &Fixture,
    site: Site,
) -> &'a EntityRecord {
    let name = span(fixture, site.name_span);
    let sites = doc
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == name)
        .collect::<Vec<_>>();
    assert_eq!(
        sites.len(),
        1,
        "one exact written Definition for {}",
        site.name
    );
    assert_source(&sites[0].source, fixture, name);
    assert_eq!(
        sites[0].syntactic_text_hash,
        content_hash(site.name.as_bytes())
    );
    let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
        panic!("written Definition resolves to its own entity")
    };
    let entity = doc
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, site.kind);
    assert_eq!(entity.language, "typescript");
    assert_eq!(entity.canonical_name, site.name);
    assert_source(
        entity.evidence.source.as_ref().unwrap(),
        fixture,
        span(fixture, site.full),
    );
    let Some(ContainerRef::Entity(parent)) = entity.container else {
        panic!("written declaration has its actual owner")
    };
    assert_eq!(sites[0].enclosing, Some(parent));
    let edges = doc
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(parent)
                && edge.object == RelationEndpoint::Entity(symbol)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1, "one source-owned Contains edge");
    assert_source(
        edges[0].evidence.source.as_ref().unwrap(),
        fixture,
        span(fixture, site.full),
    );
    entity
}

fn owner(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    site: Site,
    header: (usize, usize),
    text: &str,
) -> SymbolId {
    let doc = output.document();
    let full = span(fixture, site.full);
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| fact.kind() == SyntaxFactKind::Declaration && fact.span() == full)
        .collect::<Vec<_>>();
    assert_eq!(declarations.len(), 1);
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str().ends_with(".definition")
                && fact.span() == span(fixture, site.name_span)
                && ancestors(parsed, fact).contains(&declarations[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 1, "existing native type-owned definition");
    let entity = definition(doc, fixture, site);
    let Some(ContainerRef::Entity(module)) = entity.container else {
        unreachable!()
    };
    let module = doc
        .entities
        .iter()
        .find(|entity| entity.id == module)
        .unwrap();
    assert_eq!(module.kind, EntityKind::Module);
    assert_eq!(module.evidence.source.as_ref(), Some(&fixture.source));
    let native_headers = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.span() == span(fixture, header)
                && ancestors(parsed, fact).contains(&declarations[0].local_id())
        })
        .count();
    assert_eq!(native_headers, 1, "existing own native type header");
    let mut own_headers = 0;
    for envelope in doc
        .extensions
        .iter()
        .filter(|e| e.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
    {
        let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
        if lexical.kind() == LexicalEvidenceKind::Signature
            && lexical.subject() == FactRef::Entity(entity.id)
        {
            own_headers += 1;
            assert!(!lexical.is_truncated());
            assert_eq!(lexical.text(), text);
            assert_eq!(lexical.complete_text_hash(), content_hash(text.as_bytes()));
            assert_source(
                envelope.evidence.source.as_ref().unwrap(),
                fixture,
                span(fixture, header),
            );
        }
    }
    assert_eq!(own_headers, 1, "existing complete own IR type header");
    entity.id
}

fn trace_members(fixture: &Fixture, parsed: &ParseOutput, output: &AnalysisOutput, sites: &[Site]) {
    assert!(sites.len() <= 2);
    let rows = sites.iter().map(|site| {
        let full = span(fixture, site.full);
        let name = span(fixture, site.name_span);
        let facts = parsed.facts().iter().filter(|fact| fact.span() == full || fact.span() == name).collect::<Vec<_>>();
        assert!(facts.len() <= 16, "bounded member diagnostic");
        serde_json::json!({
            "name": site.name, "full": site.full, "name_span": site.name_span,
            "facts": facts.iter().map(|fact| serde_json::json!({"id": fact.local_id(), "parent": fact.parent(), "kind": format!("{:?}", fact.kind()), "label": fact.syntax_kind().as_str(), "ancestors": ancestors(parsed, fact)})).collect::<Vec<_>>(),
            "definition_count": output.document().occurrences.iter().filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == name).count(),
        })
    }).collect::<Vec<_>>();
    eprintln!("TYPE_MEMBER_PROOF {}", serde_json::json!({"members": rows}));
}

fn member(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    site: Site,
    owner: SymbolId,
) {
    let full = span(fixture, site.full);
    let declarations = parsed
        .facts()
        .iter()
        .filter(|fact| fact.kind() == SyntaxFactKind::Declaration && fact.span() == full)
        .collect::<Vec<_>>();
    assert_eq!(
        declarations.len(),
        1,
        "the written member retains its native Declaration"
    );
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str().ends_with(".definition")
                && fact.span() == span(fixture, site.name_span)
                && ancestors(parsed, fact).contains(&declarations[0].local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names.len(),
        1,
        "the exact member name belongs to its Declaration"
    );
    let entity = definition(output.document(), fixture, site);
    assert_eq!(entity.container, Some(ContainerRef::Entity(owner)));
}

#[test]
fn original_options_private_modifier_field_keeps_its_written_class_owner() {
    assert_eq!(OPTIONS.len(), 10_750);
    assert_eq!(
        OPTIONS.windows(2).filter(|pair| *pair == b"\r\n").count(),
        516
    );
    let tree = direct_tree(OPTIONS);
    let class = node(&tree, (1002, 1034), "class_declaration");
    let field = node(&tree, (1018, 1031), "public_field_definition");
    assert_eq!(
        field.parent().unwrap().id(),
        class.child_by_field_name("body").unwrap().id()
    );
    let name = field.child_by_field_name("name").unwrap();
    assert_eq!(
        (name.kind(), name.start_byte(), name.end_byte()),
        ("property_identifier", 1026, 1027)
    );
    assert_eq!(name.utf8_text(OPTIONS).unwrap(), "u");
    let modifiers = (0..field.named_child_count())
        .filter_map(|index| field.named_child(u32::try_from(index).unwrap()))
        .filter(|node| node.kind() == "accessibility_modifier")
        .collect::<Vec<_>>();
    assert_eq!(modifiers.len(), 1);
    assert_eq!(modifiers[0].utf8_text(OPTIONS).unwrap(), "private");
    let (fixture, parsed, output) = frame("types/test/options-test.ts", OPTIONS);
    let class = owner(
        &fixture,
        &parsed,
        &output,
        Site {
            name: "User",
            kind: EntityKind::Class,
            full: (1002, 1034),
            name_span: (1008, 1012),
        },
        (1002, 1012),
        "class User",
    );
    let field = Site {
        name: "u",
        kind: EntityKind::Field,
        full: (1018, 1031),
        name_span: (1026, 1027),
    };
    trace_members(&fixture, &parsed, &output, &[field]);
    member(&fixture, &parsed, &output, field, class);
}

#[test]
fn original_track_op_assignments_keep_written_constants_inside_their_enum() {
    assert_eq!(OPERATIONS.len(), 302);
    assert_eq!(
        OPERATIONS
            .windows(2)
            .filter(|pair| *pair == b"\r\n")
            .count(),
        14
    );
    let tree = direct_tree(OPERATIONS);
    let enumeration = node(&tree, (105, 168), "enum_declaration");
    let sites = [
        Site {
            name: "GET",
            kind: EntityKind::Constant,
            full: (134, 145),
            name_span: (134, 137),
        },
        Site {
            name: "TOUCH",
            kind: EntityKind::Constant,
            full: (150, 165),
            name_span: (150, 155),
        },
    ];
    for site in sites {
        let assignment = node(&tree, site.full, "enum_assignment");
        assert_eq!(
            assignment.parent().unwrap().id(),
            enumeration.child_by_field_name("body").unwrap().id()
        );
        let name = assignment.child_by_field_name("name").unwrap();
        assert_eq!(name.kind(), "property_identifier");
        assert_eq!((name.start_byte(), name.end_byte()), site.name_span);
        assert_eq!(name.utf8_text(OPERATIONS).unwrap(), site.name);
    }
    let (fixture, parsed, output) = frame("src/v3/reactivity/operations.ts", OPERATIONS);
    let enumeration = owner(
        &fixture,
        &parsed,
        &output,
        Site {
            name: "TrackOpTypes",
            kind: EntityKind::Enum,
            full: (105, 168),
            name_span: (116, 128),
        },
        (105, 128),
        "const enum TrackOpTypes",
    );
    trace_members(&fixture, &parsed, &output, &sites);
    for site in sites {
        member(&fixture, &parsed, &output, site, enumeration);
    }
}

#[derive(Clone, Copy)]
struct BoundaryOwner<'a> {
    name: &'static str,
    kind: EntityKind,
    full: &'a str,
    header: &'a str,
}

#[derive(Clone, Copy)]
struct BoundaryMember<'a> {
    name: &'static str,
    kind: EntityKind,
    full: &'a str,
    owner: usize,
}

fn boundary_case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn boundary_site(
    source: &str,
    name: &'static str,
    kind: EntityKind,
    full: &str,
    utf16: bool,
) -> Site {
    let start = source.find(full).unwrap();
    assert_eq!(
        source.matches(full).count(),
        1,
        "authored declaration is unambiguous"
    );
    let name_start = start + full.find(name).unwrap();
    let physical = |offset| {
        if utf16 {
            source[..offset]
                .encode_utf16()
                .count()
                .checked_mul(2)
                .unwrap()
                .checked_add(2)
                .unwrap()
        } else {
            offset
        }
    };
    Site {
        name,
        kind,
        full: (physical(start), physical(start + full.len())),
        name_span: (physical(name_start), physical(name_start + name.len())),
    }
}

fn boundary_frame(
    fixture: &Fixture,
    selected: LanguageCase,
    encoding: EncodingId,
) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let wide = limits();
    let input = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(selected),
        encoding,
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        &wide,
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
    validate_ir_document(output.document(), wide.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    (parsed, output)
}

fn boundary_records(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    source: &str,
    owners: &[BoundaryOwner<'_>],
    members: &[BoundaryMember<'_>],
    utf16: bool,
) -> Vec<SymbolId> {
    validate_ir_document(
        output.document(),
        limits().ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let mut ids = owners
        .iter()
        .map(|written| {
            let site = boundary_site(source, written.name, written.kind, written.full, utf16);
            let header_end = if utf16 {
                site.full.0
                    + written
                        .header
                        .encode_utf16()
                        .count()
                        .checked_mul(2)
                        .unwrap()
            } else {
                site.full.0 + written.header.len()
            };
            owner(
                fixture,
                parsed,
                output,
                site,
                (site.full.0, header_end),
                written.header,
            )
        })
        .collect::<Vec<_>>();
    for written in members {
        let site = boundary_site(source, written.name, written.kind, written.full, utf16);
        let label = match written.kind {
            EntityKind::Field => "typescript.field.declaration",
            EntityKind::Constant => "typescript.enum_value.declaration",
            _ => panic!("only reviewed member kinds"),
        };
        assert_eq!(
            parsed
                .facts()
                .iter()
                .filter(|fact| fact.kind() == SyntaxFactKind::Declaration
                    && fact.span() == span(fixture, site.full)
                    && fact.syntax_kind().as_str() == label)
                .count(),
            1
        );
        member(fixture, parsed, output, site, ids[written.owner]);
        ids.push(definition(output.document(), fixture, site).id);
    }
    ids
}

#[test]
fn ordinary_members_keep_native_owners_across_dialects_modifiers_and_body_edits() {
    let class = "class Box { public first = 1; protected readonly second: number = 2; private third!: number; static total = 0; readonly text = \"}\"; declare declared: number; }";
    let abstract_class =
        "abstract class AbstractBox { abstract readonly promised: number; optional?: string; }";
    let ambient = "class AmbientBox { readonly ambient: number; }";
    let enumeration = "const enum Mode { Assigned = 1, Bare, Next, Last = 9 }";
    let owners = [
        BoundaryOwner {
            name: "Box",
            kind: EntityKind::Class,
            full: class,
            header: "class Box",
        },
        BoundaryOwner {
            name: "AbstractBox",
            kind: EntityKind::Class,
            full: abstract_class,
            header: "abstract class AbstractBox",
        },
        BoundaryOwner {
            name: "AmbientBox",
            kind: EntityKind::Class,
            full: ambient,
            header: "class AmbientBox",
        },
        BoundaryOwner {
            name: "Mode",
            kind: EntityKind::Enum,
            full: enumeration,
            header: "const enum Mode",
        },
    ];
    let members = [
        BoundaryMember {
            name: "first",
            kind: EntityKind::Field,
            full: "public first = 1",
            owner: 0,
        },
        BoundaryMember {
            name: "second",
            kind: EntityKind::Field,
            full: "protected readonly second: number = 2",
            owner: 0,
        },
        BoundaryMember {
            name: "third",
            kind: EntityKind::Field,
            full: "private third!: number",
            owner: 0,
        },
        BoundaryMember {
            name: "total",
            kind: EntityKind::Field,
            full: "static total = 0",
            owner: 0,
        },
        BoundaryMember {
            name: "text",
            kind: EntityKind::Field,
            full: "readonly text = \"}\"",
            owner: 0,
        },
        BoundaryMember {
            name: "declared",
            kind: EntityKind::Field,
            full: "declare declared: number",
            owner: 0,
        },
        BoundaryMember {
            name: "promised",
            kind: EntityKind::Field,
            full: "abstract readonly promised: number",
            owner: 1,
        },
        BoundaryMember {
            name: "optional",
            kind: EntityKind::Field,
            full: "optional?: string",
            owner: 1,
        },
        BoundaryMember {
            name: "ambient",
            kind: EntityKind::Field,
            full: "readonly ambient: number",
            owner: 2,
        },
        BoundaryMember {
            name: "Assigned",
            kind: EntityKind::Constant,
            full: "Assigned = 1",
            owner: 3,
        },
        BoundaryMember {
            name: "Bare",
            kind: EntityKind::Constant,
            full: "Bare",
            owner: 3,
        },
        BoundaryMember {
            name: "Next",
            kind: EntityKind::Constant,
            full: "Next",
            owner: 3,
        },
        BoundaryMember {
            name: "Last",
            kind: EntityKind::Constant,
            full: "Last = 9",
            owner: 3,
        },
    ];
    for path in [
        "types/test/member-boundaries.ts",
        "types/test/member-boundaries.tsx",
    ] {
        let selected = boundary_case(path);
        let source =
            format!("export {class}\n{abstract_class}\ndeclare {ambient}\nexport {enumeration}\n");
        let fixture = Fixture::new(selected, source.as_bytes());
        let (parsed, output) = boundary_frame(&fixture, selected, EncodingId::utf8());
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .all(|gap| gap.reason != SkippedRegionReason::ParseError)
        );
        let ids = boundary_records(
            &fixture, &parsed, &output, &source, &owners, &members, false,
        );
        assert_eq!(
            ids.iter().copied().collect::<BTreeSet<_>>().len(),
            ids.len()
        );
        let edited_class = class.replace("public first = 1", "public first = 7");
        let edited_enum = enumeration.replace("Assigned = 1", "Assigned = 8");
        let edited = format!(
            "export {edited_class}\n{abstract_class}\ndeclare {ambient}\nexport {edited_enum}\n"
        );
        let rewritten = fixture.rewrite(edited.as_bytes());
        let (after_parse, after) = boundary_frame(&rewritten, selected, EncodingId::utf8());
        let edited_owners = [
            BoundaryOwner {
                full: &edited_class,
                ..owners[0]
            },
            owners[1],
            owners[2],
            BoundaryOwner {
                full: &edited_enum,
                ..owners[3]
            },
        ];
        let edited_members = members.map(|written| match written.name {
            "first" => BoundaryMember {
                full: "public first = 7",
                ..written
            },
            "Assigned" => BoundaryMember {
                full: "Assigned = 8",
                ..written
            },
            _ => written,
        });
        assert_eq!(
            boundary_records(
                &rewritten,
                &after_parse,
                &after,
                &edited,
                &edited_owners,
                &edited_members,
                false
            ),
            ids
        );
        assert_ne!(
            fixture.source.content_hash(),
            rewritten.source.content_hash()
        );
    }
}

#[test]
fn all_member_forms_survive_required_floor_artifact_replay_and_cancellation() {
    let selected = boundary_case("types/test/member-budget.ts");
    let class = "class Budget { /* optional class comment */ private field = 1; }";
    let enumeration =
        "const enum BudgetMode { /* optional enum comment */ Assigned = 1, Bare, Next }";
    let source = format!("export {class}\nexport {enumeration}\n");
    let owners = [
        BoundaryOwner {
            name: "Budget",
            kind: EntityKind::Class,
            full: class,
            header: "class Budget",
        },
        BoundaryOwner {
            name: "BudgetMode",
            kind: EntityKind::Enum,
            full: enumeration,
            header: "const enum BudgetMode",
        },
    ];
    let members = [
        BoundaryMember {
            name: "field",
            kind: EntityKind::Field,
            full: "private field = 1",
            owner: 0,
        },
        BoundaryMember {
            name: "Assigned",
            kind: EntityKind::Constant,
            full: "Assigned = 1",
            owner: 1,
        },
        BoundaryMember {
            name: "Bare",
            kind: EntityKind::Constant,
            full: "Bare",
            owner: 1,
        },
        BoundaryMember {
            name: "Next",
            kind: EntityKind::Constant,
            full: "Next",
            owner: 1,
        },
    ];
    let native = Arc::new(provider());
    let frontend = analyzer(&native, selected);
    let fixture = Fixture::new(selected, source.as_bytes());
    let wide = limits();
    let input = request(&fixture.snapshot, &fixture.source, selected, &wide);
    let required = native
        .required_syntax_fact_count(&input.to_parse_request(), &deadline())
        .unwrap();
    assert!(required > 1);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let (full, artifact) = frontend
        .analyze_and_capture(
            &input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let ids = boundary_records(&fixture, &parsed, &full, &source, &owners, &members, false);
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    assert!(
        artifact.syntax_fact_count() > required,
        "real optional body comments can be clipped"
    );
    let exact = limits_with_syntax_records(required);
    let exact_input = request(&fixture.snapshot, &fixture.source, selected, &exact);
    assert_eq!(
        native
            .required_syntax_fact_count(&exact_input.to_parse_request(), &deadline())
            .unwrap(),
        required
    );
    let exact_parse = execute_parse(
        native.as_ref(),
        &exact_input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let (bounded, retained) = frontend
        .analyze_and_capture(
            &exact_input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        retained.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    assert_eq!(retained.syntax_fact_count(), required);
    assert_eq!(
        boundary_records(
            &fixture,
            &exact_parse,
            &bounded,
            &source,
            &owners,
            &members,
            false
        ),
        ids
    );
    assert!(
        bounded
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-extraction-limit")
    );
    let replay = frontend
        .analyze_from_artifact(
            &exact_input,
            &retained,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(replay.document(), bounded.document());
    let successor = fixture.next_generation();
    let rebound_input = request(&successor.snapshot, &successor.source, selected, &exact);
    let rebound = frontend
        .analyze_from_artifact(
            &rebound_input,
            &retained,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        boundary_records(
            &successor,
            &exact_parse,
            &rebound,
            &source,
            &owners,
            &members,
            false
        ),
        ids
    );
    assert_eq!(
        rebound.document(),
        analyze(&frontend, &rebound_input, &ExtensionSupport::default()).document()
    );
    let short_count = required.checked_sub(1).unwrap();
    let short = limits_with_syntax_records(short_count);
    let short_input = request(&fixture.snapshot, &fixture.source, selected, &short);
    assert_eq!(
        native
            .required_syntax_fact_count(&short_input.to_parse_request(), &deadline())
            .unwrap(),
        required
    );
    assert!(
        matches!(execute_parse(native.as_ref(), &short_input.to_parse_request(), MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback, &deadline()), Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit })) if observed == required && limit == short_count)
    );
    assert!(
        matches!(frontend.prepare_artifact(&short_input, &deadline()), Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit })) if observed == required && limit == short_count)
    );
    let cancelled = Cancellation::new();
    assert!(cancelled.cancel(CancellationReason::ClientRequest));
    assert!(
        native
            .required_syntax_fact_count(&input.to_parse_request(), &cancelled)
            .is_err()
    );
    assert!(
        frontend
            .analyze_from_artifact(
                &exact_input,
                &retained,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &cancelled
            )
            .is_err()
    );
    assert_eq!(native.stats().checked_out_parsers, 0);
    let healthy_parse = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let healthy = analyze(&frontend, &input, &ExtensionSupport::default());
    assert_eq!(
        boundary_records(
            &fixture,
            &healthy_parse,
            &healthy,
            &source,
            &owners,
            &members,
            false
        ),
        ids
    );
    assert_eq!(native.stats().checked_out_parsers, 0);
    assert_eq!(fixture.snapshot.content(), source.as_bytes());
}

#[test]
fn utf16_member_sources_and_refusal_boundaries_keep_healthy_owners() {
    let selected = boundary_case("types/test/member-encoded.ts");
    let class = "class Encoded { private \u{3bb} = \"\u{96ea}\"; }";
    let enumeration = "enum EncodedMode { \u{96ea} = \"\u{1f642}\", Bare }";
    let source = format!("// \u{394}\u{1f642}\r\n{class}\r\n{enumeration}\r\n");
    let owners = [
        BoundaryOwner {
            name: "Encoded",
            kind: EntityKind::Class,
            full: class,
            header: "class Encoded",
        },
        BoundaryOwner {
            name: "EncodedMode",
            kind: EntityKind::Enum,
            full: enumeration,
            header: "enum EncodedMode",
        },
    ];
    let members = [
        BoundaryMember {
            name: "\u{3bb}",
            kind: EntityKind::Field,
            full: "private \u{3bb} = \"\u{96ea}\"",
            owner: 0,
        },
        BoundaryMember {
            name: "\u{96ea}",
            kind: EntityKind::Constant,
            full: "\u{96ea} = \"\u{1f642}\"",
            owner: 1,
        },
        BoundaryMember {
            name: "Bare",
            kind: EntityKind::Constant,
            full: "Bare",
            owner: 1,
        },
    ];
    for (encoding, little) in [("utf-16le", true), ("utf-16be", false)] {
        let mut raw = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for unit in source.encode_utf16() {
            raw.extend_from_slice(&if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        let fixture = Fixture::new(selected, &raw);
        let (parsed, output) =
            boundary_frame(&fixture, selected, EncodingId::new(encoding).unwrap());
        assert_eq!(output.document().files[0].encoding, encoding);
        assert_eq!(
            output.document().files[0].byte_length,
            u64::try_from(raw.len()).unwrap()
        );
        assert_eq!(output.document().files[0].content_hash, content_hash(&raw));
        assert_eq!(fixture.snapshot.content(), raw);
        boundary_records(&fixture, &parsed, &output, &source, &owners, &members, true);
        for written in members {
            let site = boundary_site(&source, written.name, written.kind, written.full, true);
            for (text, range) in [(written.name, site.name_span), (written.full, site.full)] {
                let bytes = &raw[range.0..range.1];
                let expected = text
                    .encode_utf16()
                    .flat_map(|unit| {
                        if little {
                            unit.to_le_bytes()
                        } else {
                            unit.to_be_bytes()
                        }
                    })
                    .collect::<Vec<_>>();
                assert_eq!(bytes, expected);
                assert_ne!(content_hash(bytes), content_hash(text.as_bytes()));
            }
        }
    }
    let healthy_class = "class Healthy { ok = 1; }";
    let healthy_enum = "enum HealthyMode { Good = 1, Bare, Next }";
    let owners = [
        BoundaryOwner {
            name: "Healthy",
            kind: EntityKind::Class,
            full: healthy_class,
            header: "class Healthy",
        },
        BoundaryOwner {
            name: "HealthyMode",
            kind: EntityKind::Enum,
            full: healthy_enum,
            header: "enum HealthyMode",
        },
    ];
    let members = [
        BoundaryMember {
            name: "ok",
            kind: EntityKind::Field,
            full: "ok = 1",
            owner: 0,
        },
        BoundaryMember {
            name: "Good",
            kind: EntityKind::Constant,
            full: "Good = 1",
            owner: 1,
        },
        BoundaryMember {
            name: "Bare",
            kind: EntityKind::Constant,
            full: "Bare",
            owner: 1,
        },
        BoundaryMember {
            name: "Next",
            kind: EntityKind::Constant,
            full: "Next",
            owner: 1,
        },
    ];
    for (refused, recovery) in [
        ("class Broken { broken: ; }\n", Some(true)),
        ("enum Broken { Bad = , }\n", Some(true)),
        ("const anonymous = class { hidden = 1; };\n", Some(false)),
        (
            "class Refused { \"quoted\" = 1; [key] = 2; #hidden = 3; }\n",
            Some(false),
        ),
        ("enum Refused { \"Quoted\" = 1, [key] = 2 }\n", Some(false)),
        ("class { nameless = 1; }\n", None),
    ] {
        let source = format!("{refused}{healthy_class}\n{healthy_enum}\n");
        let fixture = Fixture::new(selected, source.as_bytes());
        let (parsed, output) = boundary_frame(&fixture, selected, EncodingId::utf8());
        if let Some(expected) = recovery {
            assert_eq!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.reason == SkippedRegionReason::ParseError),
                expected
            );
        }
        let boundary = u64::try_from(refused.len()).unwrap();
        assert!(
            parsed
                .facts()
                .iter()
                .all(|fact| fact.kind() != SyntaxFactKind::Declaration
                    || !matches!(
                        fact.syntax_kind().as_str(),
                        "typescript.field.declaration" | "typescript.enum_value.declaration"
                    )
                    || fact.span().start_byte() >= boundary)
        );
        assert!(output.document().entities.iter().all(|entity| !matches!(
            entity.kind,
            EntityKind::Field | EntityKind::Constant
        )
            || entity.evidence.source.as_ref().unwrap().span().start_byte() >= boundary));
        boundary_records(
            &fixture, &parsed, &output, &source, &owners, &members, false,
        );
    }
    let expression = "class Inner { hidden = 1; }";
    let text = format!("const named = {expression};\n");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = boundary_frame(&fixture, selected, EncodingId::utf8());
    let written = boundary_site(&text, "Inner", EntityKind::Class, expression, false);
    let declaration = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.class_expression.declaration"
                && fact.span() == span(&fixture, written.full)
        })
        .unwrap();
    let scope = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Scope
                && fact.syntax_kind().as_str() == "typescript.class_expression.scope"
                && fact.span() == declaration.span()
        })
        .unwrap();
    assert!(ancestors(&parsed, declaration).contains(&scope.local_id()));
    let inner = definition(output.document(), &fixture, written);
    member(
        &fixture,
        &parsed,
        &output,
        boundary_site(&text, "hidden", EntityKind::Field, "hidden = 1", false),
        inner.id,
    );

    // Existing unnamed-block policy cannot turn refused type identities into file-owned fields.
    let source = "{ class Duplicate { same = 1; } }\n{ class Duplicate { same = 2; } }\n";
    let fixture = Fixture::new(selected, source.as_bytes());
    let (parsed, output) = boundary_frame(&fixture, selected, EncodingId::utf8());
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration")
            .count(),
        2
    );
    assert!(
        output
            .document()
            .entities
            .iter()
            .all(|entity| !(entity.kind == EntityKind::Class
                && entity.canonical_name == "Duplicate")
                && !(entity.kind == EntityKind::Field && entity.canonical_name == "same"))
    );
}
