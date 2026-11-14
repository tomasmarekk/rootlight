//! Anonymous callable identities distinguish declarations across transparent branches.
//! Lexical scopes remain native evidence; they do not create anonymous Function entities.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, NormalizedIrDocument};

const CALLBACK: &str = "queue((key, cb) => { return cb(key); });";
const PARAMETERS: &str = "(key, cb)";

fn branch_source(nested: bool) -> String {
    let branch = if nested {
        format!("if (flag) {{ {CALLBACK} }} else {{ {CALLBACK} }}")
    } else {
        CALLBACK.to_owned()
    };
    format!(
        "export function branchCallbacks(flag) {{\nif (flag) {{ {branch} }} else {{ {branch} }}\n}}\n"
    )
}

fn own_definition(document: &NormalizedIrDocument, span: SourceSpan) -> &EntityRecord {
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == span)
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1, "one own Definition at {span:?}");
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("the exact written NAME resolves to its own retained entity")
    };
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(
        definitions[0].source.content_hash(),
        document.files[0].content_hash
    );
    entity
}

fn callback_identities(
    fixture: &Fixture,
    parsed: &ParseOutput,
    document: &NormalizedIrDocument,
    source: &str,
) -> Vec<[SymbolId; 2]> {
    let span = |start: usize, end: usize| {
        SourceSpan::new(
            fixture.source.span().file(),
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
        .unwrap()
    };
    let owner_start = source.find("branchCallbacks").unwrap();
    let owner = own_definition(
        document,
        span(owner_start, owner_start + "branchCallbacks".len()),
    );
    assert_eq!(owner.kind, EntityKind::Function);
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .count(),
        1,
        "anonymous callbacks must not invent Function entities"
    );
    let mut identities = Vec::new();
    let mut scopes = BTreeSet::new();
    for (start, _) in source.match_indices(PARAMETERS) {
        let end = start + source[start..].find('}').unwrap() + 1;
        let lambda = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Scope
                    && fact.syntax_kind().as_str() == "typescript.lambda.scope"
                    && fact.span() == span(start, end)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            lambda.len(),
            1,
            "the actual callback Scope has exact FULL evidence"
        );
        assert!(scopes.insert(lambda[0].local_id()));
        let mut pair = Vec::new();
        for (name, offset) in [("key", start + 1), ("cb", start + 6)] {
            let name_span = span(offset, offset + name.len());
            let declaration = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.parameter.declaration"
                        && fact.span() == name_span
                })
                .collect::<Vec<_>>();
            assert_eq!(declaration.len(), 1);
            let mut parent = declaration[0].parent();
            let mut lexical_scope = None;
            for _ in 0..parsed.facts().len() {
                let Some(id) = parent else { break };
                let fact = parsed
                    .facts()
                    .iter()
                    .find(|fact| fact.local_id() == id)
                    .unwrap();
                if fact.kind() == SyntaxFactKind::Scope
                    && fact.syntax_kind().as_str() == "typescript.lambda.scope"
                {
                    lexical_scope = Some(id);
                    break;
                }
                parent = fact.parent();
            }
            assert_eq!(lexical_scope, Some(lambda[0].local_id()));
            let entity = own_definition(document, name_span);
            assert_eq!(entity.kind, EntityKind::Parameter);
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.evidence.source.as_ref().unwrap().span(), name_span);
            assert_eq!(
                entity.evidence.source.as_ref().unwrap().content_hash(),
                fixture.source.content_hash()
            );
            assert_eq!(entity.container, Some(ContainerRef::Entity(owner.id)));
            assert!(document.occurrences.iter().any(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span() == name_span
                    && site.enclosing == Some(owner.id)
                    && site.target == OccurrenceTarget::Resolved { symbol: entity.id }
            }));
            assert!(document.relations.iter().any(|relation| {
                relation.predicate == RelationPredicate::Contains
                    && relation.subject == RelationEndpoint::Entity(owner.id)
                    && relation.object == RelationEndpoint::Entity(entity.id)
            }));
            pair.push(entity.id);
        }
        identities.push(pair.try_into().unwrap());
    }
    assert_eq!(
        identities
            .iter()
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        identities.len() * 2,
        "same-name Parameters in separate callbacks retain separate identities"
    );
    assert!(
        document
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code != "syntax-error-recovery")
    );
    identities
}

fn analyze_callbacks(
    fixture: &Fixture,
    case: LanguageCase,
    source: &str,
    budget: &AnalysisLimits,
) -> Vec<[SymbolId; 2]> {
    let native = Arc::new(provider());
    let input = request(&fixture.snapshot, &fixture.source, case, budget);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, case),
        &input,
        &ExtensionSupport::default(),
    );
    callback_identities(fixture, &parsed, output.document(), source)
}

#[test]
fn disjoint_branches_keep_callback_parameter_identities() {
    for path in ["src/callbacks.ts", "src/callbacks.tsx"] {
        for nested in [false, true] {
            let case = LanguageCase {
                path,
                generated: false,
                ..CASES[5]
            };
            let source = branch_source(nested);
            let source = if path.ends_with(".tsx") {
                format!("const view = <Panel />;\n{source}")
            } else {
                source
            };
            let fixture = Fixture::new(case, source.as_bytes());
            let ids = analyze_callbacks(&fixture, case, &source, &limits());
            assert_eq!(ids.len(), if nested { 4 } else { 2 });
        }
    }
}

#[test]
fn optional_lambdas_and_body_edits_keep_parameter_identities() {
    let case = LanguageCase {
        generated: false,
        ..CASES[5]
    };
    let source = branch_source(true);
    let fixture = Fixture::new(case, source.as_bytes());
    let expected = analyze_callbacks(&fixture, case, &source, &limits());
    let inserted = source.replace("if (flag)", "queue(() => {}); {} if (flag)");
    let body_edit = inserted.replace(
        "return cb(key);",
        "/* unchanged declarations */ return cb(key) + 1;",
    );
    for source in [&inserted, &body_edit] {
        let rewritten = fixture.rewrite(source.as_bytes());
        assert_eq!(
            analyze_callbacks(&rewritten, case, source, &limits()),
            expected
        );
        let native = provider();
        let wide = limits();
        let input = request(&rewritten.snapshot, &rewritten.source, case, &wide);
        let required = native
            .required_syntax_fact_count(&input.to_parse_request(), &deadline())
            .unwrap();
        let exact = limits_with_syntax_records(required);
        assert_eq!(
            analyze_callbacks(&rewritten, case, source, &exact),
            expected,
            "omitting optional empty lambdas cannot renumber retained Parameters"
        );
    }
}

#[test]
fn genuine_ambiguous_owners_still_refuse_identity() {
    let case = LanguageCase {
        generated: false,
        ..CASES[5]
    };
    let source = format!(
        "{}consume({{ render(value) {{ return 1 }}, render(value) {{ return 2 }} }});\n",
        branch_source(false)
    );
    let fixture = Fixture::new(case, source.as_bytes());
    let native = Arc::new(provider());
    let budget = limits();
    let input = request(&fixture.snapshot, &fixture.source, case, &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, case),
        &input,
        &ExtensionSupport::default(),
    );
    assert_eq!(
        callback_identities(&fixture, &parsed, output.document(), &source).len(),
        2
    );
    assert!(
        output
            .document()
            .entities
            .iter()
            .all(|entity| { !matches!(entity.canonical_name.as_str(), "render" | "value") })
    );
    let ambiguous = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.method.declaration"
        })
        .collect::<Vec<_>>();
    assert_eq!(ambiguous.len(), 2);
    for method in ambiguous {
        assert!(output.document().skipped_regions.iter().any(|gap| {
            gap.detail == "stable-scope-identity-unavailable"
                && gap.source.span() == method.span()
                && gap.source.content_hash() == fixture.source.content_hash()
        }));
    }
    assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
}
