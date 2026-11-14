//! Native named class expressions own their written type name and members.
//! Lexical scope evidence is distinct from initializer identity and runtime aliases.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind};
use std::{
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

const ENV: &[u8] = include_bytes!("../fixtures/typescript_named_class_expression/env.ts");
const CLASS: &str = "typescript.class_expression.declaration";
const SCOPE: &str = "typescript.class_expression.scope";
const HEADER: &str = "typescript.class_header.signature";

#[derive(Clone, Copy)]
struct Written {
    name: &'static str,
    full: (usize, usize),
    name_span: (usize, usize),
}

fn case() -> LanguageCase {
    LanguageCase {
        path: "src/core/util/env.ts",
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

fn ancestry(parsed: &ParseOutput, fact: &SyntaxFact) -> Vec<u64> {
    let mut ids = Vec::new();
    let mut next = fact.parent();
    while let Some(id) = next {
        assert!(ids.len() < 64 && !ids.contains(&id));
        ids.push(id);
        next = parsed
            .facts()
            .iter()
            .find(|fact| fact.local_id() == id)
            .unwrap()
            .parent();
    }
    ids
}

fn direct_tree(bytes: &[u8]) -> Tree {
    assert!(bytes.len() < 64 * 1024);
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
        .expect("bounded independent native parse");
    cancellation.check().unwrap();
    assert_eq!(tree.root_node().kind(), "program");
    assert_eq!(
        (tree.root_node().start_byte(), tree.root_node().end_byte()),
        (0, bytes.len())
    );
    assert!(!tree.root_node().has_error() && !tree.root_node().is_missing());
    tree
}

fn node<'a>(tree: &'a Tree, full: (usize, usize), kind: &str) -> Node<'a> {
    let native = tree
        .root_node()
        .named_descendant_for_byte_range(full.0, full.1)
        .unwrap();
    assert_eq!((native.start_byte(), native.end_byte()), full);
    assert_eq!(native.kind(), kind);
    native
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
    assert_eq!(
        fixture.source.content_hash(),
        content_hash(fixture.snapshot.content())
    );
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    (parsed, output)
}

fn module<'a>(fixture: &Fixture, output: &'a AnalysisOutput) -> &'a EntityRecord {
    let found = output
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Module
                && entity.evidence.source.as_ref() == Some(&fixture.source)
        })
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "one physical file Module");
    found[0]
}

fn entity<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    written: Written,
    kind: EntityKind,
) -> &'a EntityRecord {
    let found = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span() == span(fixture, written.name_span)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        found.len(),
        1,
        "one exact written Definition for {}",
        written.name
    );
    source(&found[0].source, fixture, written.name_span);
    assert_eq!(
        found[0].syntactic_text_hash,
        content_hash(written.name.as_bytes())
    );
    let OccurrenceTarget::Resolved { symbol } = found[0].target else {
        panic!("written Definition owns a resolved entity")
    };
    let entity = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.canonical_name, written.name);
    assert_eq!(entity.language, "typescript");
    source(
        entity.evidence.source.as_ref().unwrap(),
        fixture,
        written.full,
    );
    if let Some(ContainerRef::Entity(parent)) = entity.container {
        assert_eq!(found[0].enclosing, Some(parent));
        let edges = output
            .document()
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(parent)
                    && edge.object == RelationEndpoint::Entity(symbol)
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), 1);
        source(
            edges[0].evidence.source.as_ref().unwrap(),
            fixture,
            written.full,
        );
    } else {
        panic!("written declaration retains an explicit semantic container")
    }
    entity
}

fn declaration<'a>(
    fixture: &Fixture,
    parsed: &'a ParseOutput,
    written: Written,
    label: &str,
) -> &'a SyntaxFact {
    let found = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == label
                && fact.span() == span(fixture, written.full)
        })
        .collect::<Vec<_>>();
    if found.is_empty() {
        let nearby = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.span() == span(fixture, written.full)
                    || fact.span() == span(fixture, written.name_span)
            })
            .take(12)
            .map(|fact| {
                (
                    fact.local_id(),
                    fact.parent(),
                    fact.kind(),
                    fact.syntax_kind().as_str(),
                )
            })
            .collect::<Vec<_>>();
        eprintln!("NAMED_CLASS_PROOF {label} {nearby:?}");
    }
    assert_eq!(
        found.len(),
        1,
        "the named class expression retains its own native Declaration"
    );
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str().ends_with(".definition")
                && fact.span() == span(fixture, written.name_span)
                && ancestry(parsed, fact).contains(&found[0].local_id())
        })
        .count();
    assert_eq!(names, 1, "name belongs to this exact native declaration");
    found[0]
}

fn class(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    written: Written,
    header: &str,
) -> SymbolId {
    let declared = declaration(fixture, parsed, written, CLASS);
    let scopes = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Scope
                && fact.syntax_kind().as_str() == SCOPE
                && fact.span() == span(fixture, written.full)
        })
        .collect::<Vec<_>>();
    assert_eq!(scopes.len(), 1, "one expression-local name scope");
    assert!(ancestry(parsed, declared).contains(&scopes[0].local_id()));
    let header_span = span(fixture, (written.full.0, written.full.0 + header.len()));
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == HEADER
                && fact.span() == header_span
                && ancestry(parsed, fact).contains(&declared.local_id()))
            .count(),
        1
    );
    let owned = entity(fixture, output, written, EntityKind::Class);
    let mut count = 0;
    for envelope in output
        .document()
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
    {
        let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
        if lexical.kind() == LexicalEvidenceKind::Signature
            && lexical.subject() == FactRef::Entity(owned.id)
        {
            count += 1;
            assert!(!lexical.is_truncated());
            assert_eq!(lexical.text(), header);
            assert_eq!(
                lexical.complete_text_hash(),
                content_hash(header.as_bytes())
            );
            source(
                envelope.evidence.source.as_ref().unwrap(),
                fixture,
                (written.full.0, written.full.0 + header.len()),
            );
        }
    }
    assert_eq!(count, 1, "one complete authored Class header");
    owned.id
}

fn member(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    written: Written,
    kind: EntityKind,
    parent: SymbolId,
) -> SymbolId {
    let label = if kind == EntityKind::Field {
        "typescript.field.declaration"
    } else {
        "typescript.method.declaration"
    };
    declaration(fixture, parsed, written, label);
    let owned = entity(fixture, output, written, kind);
    assert_eq!(owned.container, Some(ContainerRef::Entity(parent)));
    owned.id
}

fn range(text: &str, full: &str, name: &'static str) -> Written {
    assert_eq!(text.matches(full).count(), 1);
    let start = text.find(full).unwrap();
    let name_start = start + full.find(name).unwrap();
    Written {
        name,
        full: (start, start + full.len()),
        name_span: (name_start, name_start + name.len()),
    }
}

fn excludes(
    fixture: &Fixture,
    output: &AnalysisOutput,
    full: (usize, usize),
    ids: &[SymbolId],
    call: bool,
) {
    let sites = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.source.span() == span(fixture, full)
                && if call {
                    site.role == OccurrenceRole::CallSite
                } else {
                    matches!(
                        site.role,
                        OccurrenceRole::Reference | OccurrenceRole::TypeUse
                    )
                }
        })
        .collect::<Vec<_>>();
    assert!(
        !sites.is_empty(),
        "the authored outer reference/call remains observable"
    );
    for site in sites {
        source(&site.source, fixture, full);
        match &site.target {
            OccurrenceTarget::Resolved { symbol } => assert!(!ids.contains(symbol)),
            OccurrenceTarget::Candidates { symbols, .. } => {
                assert!(symbols.iter().all(|symbol| !ids.contains(symbol)))
            }
            OccurrenceTarget::Unresolved { .. } => {}
        }
    }
}

#[test]
fn original_env_named_class_expression_owns_its_written_type_field_and_methods() {
    assert_eq!(ENV.len(), 2854);
    let tree = direct_tree(ENV);
    let written = Written {
        name: "Set",
        full: (2406, 2706),
        name_span: (2412, 2415),
    };
    let native = node(&tree, written.full, "class");
    assert_eq!(
        native.child_by_field_name("name"),
        Some(node(&tree, written.name_span, "type_identifier"))
    );
    assert_eq!(
        (
            native.child_by_field_name("body").unwrap().start_byte(),
            native.child_by_field_name("body").unwrap().end_byte()
        ),
        (2437, 2706)
    );
    assert_eq!(&ENV[2406..2436], b"class Set implements SimpleSet");
    let assignment = native.parent().unwrap();
    assert_eq!(assignment.kind(), "assignment_expression");
    assert_eq!(assignment.child_by_field_name("right"), Some(native));
    assert_eq!(
        assignment
            .child_by_field_name("left")
            .unwrap()
            .utf8_text(ENV)
            .unwrap(),
        "_Set"
    );
    let field = Written {
        name: "set",
        full: (2444, 2494),
        name_span: (2444, 2447),
    };
    let field_node = node(&tree, field.full, "public_field_definition");
    assert_eq!(field_node.parent(), native.child_by_field_name("body"));
    assert_eq!(
        field_node.child_by_field_name("name"),
        Some(node(&tree, field.name_span, "property_identifier"))
    );
    let methods = [
        Written {
            name: "has",
            full: (2502, 2573),
            name_span: (2502, 2505),
        },
        Written {
            name: "add",
            full: (2579, 2641),
            name_span: (2579, 2582),
        },
        Written {
            name: "clear",
            full: (2647, 2701),
            name_span: (2647, 2652),
        },
    ];
    for method in methods {
        assert_eq!(
            node(&tree, method.full, "method_definition").parent(),
            native.child_by_field_name("body")
        );
    }
    let fixture = Fixture::new(case(), ENV);
    let (parsed, output) = frame(&fixture);
    let module = module(&fixture, &output).id;
    let variable = entity(
        &fixture,
        &output,
        Written {
            name: "_Set",
            full: (2160, 2164),
            name_span: (2160, 2164),
        },
        EntityKind::Variable,
    )
    .id;
    assert!(
        parsed
            .facts()
            .iter()
            .any(|fact| fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str().contains(".export_")
                && fact.span() == span(&fixture, (2846, 2850)))
    );
    let class = class(
        &fixture,
        &parsed,
        &output,
        written,
        "class Set implements SimpleSet",
    );
    assert_eq!(
        entity(&fixture, &output, written, EntityKind::Class).container,
        Some(ContainerRef::Entity(module))
    );
    assert_ne!(class, variable);
    member(&fixture, &parsed, &output, field, EntityKind::Field, class);
    for method in methods {
        member(
            &fixture,
            &parsed,
            &output,
            method,
            EntityKind::Method,
            class,
        );
    }
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "_Set")
    );
    for marker in ["typeof Set !==", "isNative(Set)", "_Set = Set"] {
        let text = std::str::from_utf8(ENV).unwrap();
        let base = text.find(marker).unwrap();
        let start = base + marker.rfind("Set").unwrap();
        excludes(&fixture, &output, (start, start + 3), &[class], false);
    }
}

#[test]
fn named_class_expression_scopes_keep_initializer_and_outer_bindings_separate() {
    let first = "class Set { value: Set = seed; self() { return Set; } }";
    let second = "class Set { other: Set = seed; }";
    for outer in [
        "const Set = externalValue;",
        "import { External as Set } from './external';",
    ] {
        let text = format!(
            "{outer}\n{{ const before = Set; Set(); const Factory = {first}; const between = Set; Set(); const Other = {second}; const after = Set; Set(); }}\n"
        );
        let tree = direct_tree(text.as_bytes());
        for (full, variable) in [(first, "Factory"), (second, "Other")] {
            let site = range(&text, full, "Set");
            let native = node(&tree, site.full, "class");
            let initializer = native.parent().unwrap();
            assert_eq!(initializer.kind(), "variable_declarator");
            assert_eq!(initializer.child_by_field_name("value"), Some(native));
            assert_eq!(
                initializer
                    .child_by_field_name("name")
                    .unwrap()
                    .utf8_text(text.as_bytes())
                    .unwrap(),
                variable
            );
            assert_eq!(
                native.child_by_field_name("name").unwrap().kind(),
                "type_identifier"
            );
        }
        let fixture = Fixture::new(case(), text.as_bytes());
        let (parsed, output) = frame(&fixture);
        module(&fixture, &output);
        let classes = [range(&text, first, "Set"), range(&text, second, "Set")];
        let ids = classes.map(|site| class(&fixture, &parsed, &output, site, "class Set"));
        assert_ne!(
            ids[0], ids[1],
            "repeated names retain distinct expression identities"
        );
        let fields = [
            range(&text, "value: Set = seed", "value"),
            range(&text, "other: Set = seed", "other"),
        ];
        let field_ids = [
            member(
                &fixture,
                &parsed,
                &output,
                fields[0],
                EntityKind::Field,
                ids[0],
            ),
            member(
                &fixture,
                &parsed,
                &output,
                fields[1],
                EntityKind::Field,
                ids[1],
            ),
        ];
        let method = range(&text, "self() { return Set; }", "self");
        member(
            &fixture,
            &parsed,
            &output,
            method,
            EntityKind::Method,
            ids[0],
        );
        for (index, variable) in ["Factory", "Other"].into_iter().enumerate() {
            let full = if index == 0 {
                format!("Factory = {first}")
            } else {
                format!("Other = {second}")
            };
            let binding = entity(
                &fixture,
                &output,
                range(&text, &full, variable),
                EntityKind::Variable,
            );
            assert_ne!(
                binding.id, ids[index],
                "initializer binding is not an alias identity"
            );
            assert_ne!(binding.id, field_ids[index]);
        }
        for marker in ["before = Set", "between = Set", "after = Set"] {
            let start = text.find(marker).unwrap() + marker.rfind("Set").unwrap();
            excludes(&fixture, &output, (start, start + 3), &ids, false);
            for fact in parsed.facts().iter().filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.span() == span(&fixture, (start, start + 3))
            }) {
                assert!(ancestry(&parsed, fact).iter().all(|id| {
                    parsed
                        .facts()
                        .iter()
                        .find(|fact| fact.local_id() == *id)
                        .unwrap()
                        .syntax_kind()
                        .as_str()
                        != SCOPE
                }));
            }
        }
        for (start, _) in text.match_indices("Set();") {
            excludes(&fixture, &output, (start, start + 3), &ids, true);
        }
        for (index, marker) in ["value: Set", "other: Set"].into_iter().enumerate() {
            let start = text.find(marker).unwrap() + marker.rfind("Set").unwrap();
            let references = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str().ends_with(".reference")
                        && fact.span() == span(&fixture, (start, start + 3))
                })
                .collect::<Vec<_>>();
            assert!(!references.is_empty());
            let scope = parsed
                .facts()
                .iter()
                .find(|fact| {
                    fact.kind() == SyntaxFactKind::Scope
                        && fact.syntax_kind().as_str() == SCOPE
                        && fact.span() == span(&fixture, classes[index].full)
                })
                .unwrap();
            assert!(
                references
                    .iter()
                    .all(|fact| ancestry(&parsed, fact).contains(&scope.local_id()))
            );
        }
        // Native single-file analysis need not resolve general self/import reads or calls.
        // The asserted positive binding is the exact own Definition and native name scope.
        let edited = text.replace("value: Set = seed", "value: Set = differentSeed");
        let rewritten = fixture.rewrite(edited.as_bytes());
        let (after_parse, after) = frame(&rewritten);
        let after_classes = [
            range(
                &edited,
                "class Set { value: Set = differentSeed; self() { return Set; } }",
                "Set",
            ),
            range(&edited, second, "Set"),
        ];
        assert_eq!(
            after_classes.map(|site| class(&rewritten, &after_parse, &after, site, "class Set")),
            ids
        );
        assert_eq!(
            member(
                &rewritten,
                &after_parse,
                &after,
                range(&edited, "value: Set = differentSeed", "value"),
                EntityKind::Field,
                ids[0]
            ),
            field_ids[0]
        );
        assert_eq!(
            member(
                &rewritten,
                &after_parse,
                &after,
                range(&edited, "other: Set = seed", "other"),
                EntityKind::Field,
                ids[1]
            ),
            field_ids[1]
        );
        assert_ne!(
            fixture.source.content_hash(),
            rewritten.source.content_hash()
        );
    }
    for (refused, recovery) in [
        ("const Anonymous = class { hidden = 1; };\n", false),
        ("const Broken = class Set { hidden: ; };\n", true),
    ] {
        let healthy = "class Healthy { good = 1; }";
        let text = format!("{refused}const Kept = {healthy};\n");
        let fixture = Fixture::new(case(), text.as_bytes());
        let (parsed, output) = frame(&fixture);
        assert_eq!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.reason == SkippedRegionReason::ParseError),
            recovery
        );
        let end = u64::try_from(refused.len()).unwrap();
        assert!(
            parsed
                .facts()
                .iter()
                .all(|fact| !(fact.span().start_byte() < end
                    && ((fact.kind() == SyntaxFactKind::Declaration
                        && matches!(
                            fact.syntax_kind().as_str(),
                            CLASS | "typescript.field.declaration"
                        ))
                        || (fact.kind() == SyntaxFactKind::Signature
                            && fact.syntax_kind().as_str() == HEADER))))
        );
        let owned = class(
            &fixture,
            &parsed,
            &output,
            range(&text, healthy, "Healthy"),
            "class Healthy",
        );
        member(
            &fixture,
            &parsed,
            &output,
            range(&text, "good = 1", "good"),
            EntityKind::Field,
            owned,
        );
    }
}

#[test]
fn named_class_scope_survives_required_admission_artifacts_utf16_and_cancellation() {
    let expression = "class Local { /* optional body evidence */ field: Local = seed; }";
    let text = format!("() => 1;\nlet holder; holder = {expression};\n");
    let written = range(&text, expression, "Local");
    let field = range(&text, "field: Local = seed", "field");
    let fixture = Fixture::new(case(), text.as_bytes());
    let native = Arc::new(provider());
    let frontend = analyzer(&native, case());
    let wide = limits();
    let input = request(&fixture.snapshot, &fixture.source, case(), &wide);
    let check = |fixture: &Fixture, parsed: &ParseOutput, output: &AnalysisOutput| {
        let owned = class(fixture, parsed, output, written, "class Local");
        [
            owned,
            member(fixture, parsed, output, field, EntityKind::Field, owned),
        ]
    };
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
    let ids = check(&fixture, &parsed, &full);
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Scope
                && fact.syntax_kind().as_str() == "typescript.lambda.scope")
            .count(),
        1,
        "the naked lambda owns its required formal Signature"
    );
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    assert!(
        artifact.syntax_fact_count() > required,
        "real optional body evidence is clipped"
    );
    let exact = limits_with_syntax_records(required);
    let exact_input = request(&fixture.snapshot, &fixture.source, case(), &exact);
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
    assert_eq!(retained.syntax_fact_count(), required);
    let lambda_scopes = exact_parse
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Scope
                && fact.syntax_kind().as_str() == "typescript.lambda.scope"
        })
        .collect::<Vec<_>>();
    assert_eq!(
        lambda_scopes.len(),
        1,
        "exact admission retains the mandatory formal Signature's actual owner"
    );
    assert_eq!(
        lambda_scopes[0].span(),
        span(&fixture, (0, "() => 1".len()))
    );
    let formals = exact_parse
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == "typescript.parameters.signature"
                && fact.span() == span(&fixture, (0, 2))
        })
        .collect::<Vec<_>>();
    assert_eq!(formals.len(), 1);
    assert_eq!(formals[0].parent(), Some(lambda_scopes[0].local_id()));
    assert_eq!(
        retained.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    assert_eq!(check(&fixture, &exact_parse, &bounded), ids);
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
    let rebound_input = request(&successor.snapshot, &successor.source, case(), &exact);
    let rebound = frontend
        .analyze_from_artifact(
            &rebound_input,
            &retained,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(check(&successor, &exact_parse, &rebound), ids);
    assert_eq!(
        rebound.document(),
        analyze(&frontend, &rebound_input, &ExtensionSupport::default()).document()
    );
    let short_count = required.checked_sub(1).unwrap();
    let short = limits_with_syntax_records(short_count);
    let short_input = request(&fixture.snapshot, &fixture.source, case(), &short);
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
    assert_eq!(
        check(
            &fixture,
            &healthy_parse,
            &analyze(&frontend, &input, &ExtensionSupport::default())
        ),
        ids
    );
    assert_eq!(native.stats().checked_out_parsers, 0);

    let expression = "class Local { private \u{3bb}: Local = seed; }";
    let text = format!("// \u{394}\u{1f642}\r\nlet holder; holder = {expression};\r\n");
    let decoded_class = range(&text, expression, "Local");
    let decoded_field = range(&text, "private \u{3bb}: Local = seed", "\u{3bb}");
    let physical = |offset: usize| {
        text[..offset]
            .encode_utf16()
            .count()
            .checked_mul(2)
            .unwrap()
            .checked_add(2)
            .unwrap()
    };
    let map = |written: Written| Written {
        full: (physical(written.full.0), physical(written.full.1)),
        name_span: (physical(written.name_span.0), physical(written.name_span.1)),
        ..written
    };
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
        let fixture = Fixture::new(case(), &raw);
        let input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(case()),
            EncodingId::new(encoding).unwrap(),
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
        let output = analyze(&frontend, &input, &ExtensionSupport::default());
        validate_ir_document(output.document(), wide.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(output.document().files[0].encoding, encoding);
        assert_eq!(
            output.document().files[0].byte_length,
            u64::try_from(raw.len()).unwrap()
        );
        assert_eq!(output.document().files[0].content_hash, content_hash(&raw));
        let class_site = map(decoded_class);
        let declared = declaration(&fixture, &parsed, class_site, CLASS);
        let scope = parsed
            .facts()
            .iter()
            .find(|fact| {
                fact.kind() == SyntaxFactKind::Scope
                    && fact.syntax_kind().as_str() == SCOPE
                    && fact.span() == span(&fixture, class_site.full)
            })
            .unwrap();
        assert!(ancestry(&parsed, declared).contains(&scope.local_id()));
        let owned = entity(&fixture, &output, class_site, EntityKind::Class).id;
        let field_site = map(decoded_field);
        member(
            &fixture,
            &parsed,
            &output,
            field_site,
            EntityKind::Field,
            owned,
        );
        let header = (
            class_site.full.0,
            physical(decoded_class.full.0 + "class Local".len()),
        );
        assert_eq!(
            parsed
                .facts()
                .iter()
                .filter(|fact| fact.kind() == SyntaxFactKind::Signature
                    && fact.syntax_kind().as_str() == HEADER
                    && fact.span() == span(&fixture, header)
                    && ancestry(&parsed, fact).contains(&declared.local_id()))
                .count(),
            1
        );
        let signatures = output
            .document()
            .extensions
            .iter()
            .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            .filter(|envelope| {
                let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                if lexical.kind() != LexicalEvidenceKind::Signature
                    || lexical.subject() != FactRef::Entity(owned)
                {
                    return false;
                }
                assert!(!lexical.is_truncated());
                assert_eq!(lexical.text(), "class Local");
                assert_eq!(lexical.complete_text_hash(), content_hash(b"class Local"));
                source(envelope.evidence.source.as_ref().unwrap(), &fixture, header);
                true
            })
            .count();
        assert_eq!(signatures, 1);
        for (decoded, actual) in [(decoded_class, class_site), (decoded_field, field_site)] {
            for (text, range) in [
                (decoded.name, actual.name_span),
                (&text[decoded.full.0..decoded.full.1], actual.full),
            ] {
                let physical = &raw[range.0..range.1];
                let encoded = text
                    .encode_utf16()
                    .flat_map(|unit| {
                        if little {
                            unit.to_le_bytes()
                        } else {
                            unit.to_be_bytes()
                        }
                    })
                    .collect::<Vec<_>>();
                assert_eq!(physical, encoded);
                assert_ne!(content_hash(physical), content_hash(text.as_bytes()));
            }
        }
    }
}
