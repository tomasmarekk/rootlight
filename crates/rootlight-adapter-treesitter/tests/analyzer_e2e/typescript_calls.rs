//! Direct module function calls require native binding and write-absence proof.
//! Public regressions retain the authored call leaf through normalized identity.

use super::*;
use rootlight_ir::{FactRef, derive_relation_record_id};

const VUE: &str = include_str!("../fixtures/typescript_calls/vue-util.ts");
const DIRECT_CALL_MARKER: &str = "typescript.direct_module_call.call";
const SITE_CALL_MARKER: &str = "typescript.direct_module_call_site.call";

fn case() -> LanguageCase {
    *CASES.iter().find(|case| case.name == "typescript").unwrap()
}

fn run(source: &str) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let case = case();
    run_with(&analyzer(&provider, case), source)
}

fn run_with(analyzer: &TreeSitterAnalyzer, source: &str) -> AnalysisOutput {
    let case = case();
    let fixture = Fixture::new(case, source.as_bytes());
    let result = analyze(
        analyzer,
        &request(&fixture.snapshot, &fixture.source, case, &limits()),
        &ExtensionSupport::default(),
    );
    validate_ir_document(
        result.document(),
        limits().ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    result
}

fn check_call(output: &AnalysisOutput, source: &str, owner: &str, target: &str, start: usize) {
    let document = output.document();
    let function = |name: &str| {
        let matches = document
            .entities
            .iter()
            .filter(|entity| {
                entity.language == "typescript"
                    && entity.kind == EntityKind::Function
                    && entity.canonical_name == name
            })
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 1, "function {name}");
        matches[0]
    };
    let owner = function(owner);
    let target = function(target);
    let calls = document
        .relations
        .iter()
        .filter(|relation| {
            relation.predicate == RelationPredicate::Calls
                && relation.subject == RelationEndpoint::Entity(owner.id)
                && relation.object == RelationEndpoint::Entity(target.id)
                && relation.evidence.source.as_ref().is_some_and(|reference| {
                    reference.span().start_byte() == u64::try_from(start).unwrap()
                })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        calls.len(),
        1,
        "exact source-backed direct call {owner:?} -> {target:?}"
    );
    let relation = calls[0];
    let witness = relation.evidence.source.as_ref().unwrap();
    assert_eq!(
        witness.span().end_byte(),
        u64::try_from(start + target.canonical_name.len()).unwrap()
    );
    assert_eq!(
        &source.as_bytes()[start..usize::try_from(witness.span().end_byte()).unwrap()],
        target.canonical_name.as_bytes()
    );
    assert_eq!(witness.content_hash(), content_hash(source.as_bytes()));
    let occurrence = document
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.enclosing == Some(owner.id)
                && occurrence.target == (OccurrenceTarget::Resolved { symbol: target.id })
                && occurrence.source == *witness
        })
        .unwrap();
    assert_eq!(occurrence.syntax_kind, DIRECT_CALL_MARKER);
    let mut parents = vec![
        FactRef::Entity(owner.id),
        FactRef::Fact(occurrence.id),
        FactRef::Entity(target.id),
    ];
    parents.sort_unstable();
    parents.dedup();
    assert_eq!(relation.evidence.derivation, parents);
    assert_eq!(relation.id, derive_relation_record_id(relation).unwrap());
}

#[test]
fn vue_direct_module_function_call_has_exact_written_binding() {
    assert_eq!(&VUE[2018..2023], "isDef");
    let output = run(VUE);
    check_call(&output, VUE, "isPromise", "isDef", 2018);
}

#[test]
fn value_bindings_writes_and_dynamic_contexts_never_invent_exact_calls() {
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case());
    for body in [
        "export function caller(target: () => unknown){return target()}",
        "export function caller(){let target=()=>0;return target()}",
        "export function caller(){target();var target: () => unknown}",
        "export function caller(){ {const target=()=>0;target()} }",
        "export function caller(){try{throw 0}catch(target){target()}}",
        "export function caller(){const {target}=holder;target()}",
        "export function caller(){const [target]=holder;target()}",
        "import {other as target} from './other';export function caller(){target()}",
        "target=replacement;export function caller(){target()}",
        "function mutate(){target=replacement} export function caller(){target()}",
        "target+=replacement;export function caller(){target()}",
        "target||=replacement;export function caller(){target()}",
        "target++;export function caller(){target()}",
        "({target}=holder);export function caller(){target()}",
        "for(target of values){} export function caller(){target()}",
        "export function caller(){eval('target=replacement');target()}",
        r"export function caller(){e\u0076al('target=replacement');target()}",
        "export function caller(){return object.target()}",
        "export function caller(){return object['target']()}",
        "export function caller(){return target?.()}",
        "export function caller(){return (target)()}",
        "namespace nested.target {export const value=0} export function caller(){target()}",
        "export function caller(){with(scope){target()}}",
        "function target(value:unknown){return value} export function caller(){target()}",
    ] {
        let source = format!("export function target(value:unknown){{return value}}\n{body}");
        let output = run_with(&analyzer, &source);
        assert!(
            !output
                .document()
                .relations
                .iter()
                .any(|relation| relation.predicate == RelationPredicate::Calls),
            "{body}: {:?}",
            output.document().relations
        );
    }
    let script = "function target(){} function caller(){target()}";
    let output = run_with(&analyzer, script);
    assert!(
        !output
            .document()
            .relations
            .iter()
            .any(|relation| relation.predicate == RelationPredicate::Calls)
    );
}

#[test]
fn escaped_definition_and_nested_block_keep_exact_lexical_call_identity() {
    let source = r"export function t\u0061rget(value:unknown){return value} export function caller(){if(flag){return target(1)}}";
    let output = run(source);
    check_call(
        &output,
        source,
        "caller",
        "target",
        source.rfind("target(1)").unwrap(),
    );
}

#[test]
fn native_module_call_proof_replays_only_with_matching_source_generation() {
    let source = "export function target(value:unknown){return value} export function caller(){return target(1)}";
    let provider = Arc::new(provider());
    let case = case();
    let analyzer = analyzer(&provider, case);
    let fixture = Fixture::new(case, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let next = fixture.next_generation();
    let next_request = request(&next.snapshot, &next.source, case, &budget);
    let fresh = analyze(&analyzer, &next_request, &ExtensionSupport::default());
    let replay = analyzer
        .analyze_from_artifact(
            &next_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    check_call(
        &first,
        source,
        "caller",
        "target",
        source.rfind("target(1)").unwrap(),
    );
    check_call(
        &replay,
        source,
        "caller",
        "target",
        source.rfind("target(1)").unwrap(),
    );
    assert!(
        replay
            .document()
            .occurrences
            .iter()
            .all(|row| row.source.generation() == next.source.generation())
    );
    let changed = fixture.rewrite(
        source
            .replace("return target(1)", "target=replacement;return target(1)")
            .as_bytes(),
    );
    let changed_request = request(&changed.snapshot, &changed.source, case, &budget);
    assert!(
        analyzer
            .analyze_from_artifact(
                &changed_request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline()
            )
            .is_err()
    );
}

const VUE_CALLBACK_ORIGINAL: &[u8] = include_bytes!("../fixtures/vue_direct_calls/codegen.spec.ts");

fn check_site_call_evidence(
    document: &rootlight_ir::NormalizedIrDocument,
    site: &rootlight_ir::OccurrenceRecord,
    target: SymbolId,
) {
    let calls: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source)
        })
        .collect();
    assert_eq!(
        calls.len(),
        1,
        "one Calls relation for this exact written site"
    );
    let relation = calls[0];
    assert_eq!(relation.subject, RelationEndpoint::Occurrence(site.id));
    assert_eq!(relation.object, RelationEndpoint::Entity(target));
    assert_eq!(site.evidence.source.as_ref(), Some(&site.source));
    let mut parents = vec![FactRef::Fact(site.id), FactRef::Entity(target)];
    parents.sort_unstable();
    parents.dedup();
    assert_eq!(relation.evidence.derivation, parents);
    assert_eq!(relation.id, derive_relation_record_id(relation).unwrap());
    assert!(!document.skipped_regions.iter().any(|gap| {
        matches!(
            gap.detail.as_str(),
            "typescript-direct-module-call-caller-unavailable"
                | "typescript-direct-module-call-binding-unavailable"
        ) && gap.source == site.source
    }));
}

fn check_site_call(
    document: &rootlight_ir::NormalizedIrDocument,
    raw: &[u8],
    start: u64,
    end: u64,
    name: &str,
    marker: &str,
) -> SymbolId {
    let targets: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| {
            entity.language == "typescript"
                && entity.kind == EntityKind::Function
                && entity.canonical_name == name
        })
        .collect();
    assert_eq!(targets.len(), 1);
    let target = targets[0];
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && matches!(
                    site.syntax_kind.as_str(),
                    DIRECT_CALL_MARKER | SITE_CALL_MARKER
                )
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    assert_eq!(sites.len(), 1);
    let site = sites[0];
    assert_eq!(site.syntax_kind, marker);
    assert_eq!(
        site.target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
    assert_eq!(site.source.content_hash(), content_hash(raw));
    let target_source = target.evidence.source.as_ref().unwrap();
    assert_eq!(site.source.repository(), target_source.repository());
    assert_eq!(site.source.generation(), target_source.generation());
    assert_eq!(site.source.span().file(), target_source.span().file());
    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
    assert_eq!(
        &raw[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()],
        name.as_bytes()
    );
    check_site_call_evidence(document, site, target.id);
    target.id
}

#[test]
fn original_vue_callback_call_keeps_exact_callee_without_inventing_a_caller() {
    assert_eq!(VUE_CALLBACK_ORIGINAL.len(), 28508);
    assert_eq!(
        VUE_CALLBACK_ORIGINAL
            .windows(2)
            .filter(|pair| *pair == b"\r\n")
            .count(),
        743
    );
    assert_eq!(&VUE_CALLBACK_ORIGINAL[386..399], b"assertCodegen");
    assert_eq!(&VUE_CALLBACK_ORIGINAL[1131..1144], b"assertCodegen");
    let text = std::str::from_utf8(VUE_CALLBACK_ORIGINAL).unwrap();
    let output = run(text);
    let target = check_site_call(
        output.document(),
        VUE_CALLBACK_ORIGINAL,
        1131,
        1144,
        "assertCodegen",
        SITE_CALL_MARKER,
    );
    let functions: Vec<_> = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function)
        .collect();
    assert_eq!(functions.len(), 1);
    assert_eq!(functions[0].id, target);
    assert!(output.document().occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Definition
            && site.source.span().start_byte() == 386
            && site.source.span().end_byte() == 399
            && site.target == OccurrenceTarget::Resolved { symbol: target }
    }));
}

#[test]
fn callback_and_module_sites_separate_callee_binding_from_callable_ownership() {
    for source in [
        "export function target(){} queue(()=>target());",
        "export function target(){} const callback=()=>target();",
        "export function target(){} queue(()=>{return target()});",
        "export function target(){} target();",
    ] {
        let output = run(source);
        let start = u64::try_from(source.rfind("target()").unwrap()).unwrap();
        check_site_call(
            output.document(),
            source.as_bytes(),
            start,
            start + 6,
            "target",
            SITE_CALL_MARKER,
        );
        assert_eq!(
            output
                .document()
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Function)
                .count(),
            1
        );
    }
}

#[test]
fn site_calls_keep_distinct_occurrences_in_recorded_non_function_contexts() {
    struct Context {
        fragment: &'static str,
        kind: EntityKind,
        name: Option<&'static str>,
        marker: &'static str,
    }
    let source = "export function target(){}\n/* first */target();\n/* second */target();\nconst result=target();\nconst callback=()=>target();\nclass Owner{invoke(){target();}}\nfunction caller(){target()}\nfunction wrapped(){const inner=target();}";
    let output = run(source);
    let document = output.document();
    let mut sites = std::collections::BTreeSet::new();
    let mut relations = std::collections::BTreeSet::new();
    for expected in [
        Context {
            fragment: "/* first */target();",
            kind: EntityKind::Module,
            name: None,
            marker: SITE_CALL_MARKER,
        },
        Context {
            fragment: "/* second */target();",
            kind: EntityKind::Module,
            name: None,
            marker: SITE_CALL_MARKER,
        },
        Context {
            fragment: "const result=target();",
            kind: EntityKind::Variable,
            name: Some("result"),
            marker: SITE_CALL_MARKER,
        },
        Context {
            fragment: "const callback=()=>target();",
            kind: EntityKind::Variable,
            name: Some("callback"),
            marker: SITE_CALL_MARKER,
        },
        Context {
            fragment: "invoke(){target();}",
            kind: EntityKind::Method,
            name: Some("invoke"),
            marker: SITE_CALL_MARKER,
        },
        Context {
            fragment: "const inner=target();",
            kind: EntityKind::Variable,
            name: Some("inner"),
            marker: DIRECT_CALL_MARKER,
        },
    ] {
        assert_eq!(source.matches(expected.fragment).count(), 1);
        let start = u64::try_from(
            source.find(expected.fragment).unwrap() + expected.fragment.rfind("target()").unwrap(),
        )
        .unwrap();
        let target = check_site_call(
            document,
            source.as_bytes(),
            start,
            start + 6,
            "target",
            expected.marker,
        );
        let site = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 6
            })
            .unwrap();
        let enclosing = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        assert_eq!(enclosing.kind, expected.kind);
        if let Some(name) = expected.name {
            assert_eq!(enclosing.canonical_name, name);
        }
        let relation = document
            .relations
            .iter()
            .find(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.object == RelationEndpoint::Entity(target)
            })
            .unwrap();
        assert!(sites.insert(site.id));
        assert!(relations.insert(relation.id));
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Entity(enclosing.id)
        }));
    }
    assert_eq!(sites.len(), 6);
    assert_eq!(relations.len(), 6);
    check_call(
        &output,
        source,
        "caller",
        "target",
        source.find("caller(){target()").unwrap() + "caller(){".len(),
    );
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Calls)
            .count(),
        7
    );
    let functions: std::collections::BTreeSet<_> = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function)
        .map(|entity| entity.canonical_name.as_str())
        .collect();
    assert_eq!(
        functions,
        std::collections::BTreeSet::from(["caller", "target", "wrapped"])
    );
    assert!(
        document
            .entities
            .iter()
            .all(|entity| entity.kind != EntityKind::Closure)
    );
}

#[test]
fn inline_scopes_keep_lexical_enclosing_without_donating_a_function_caller() {
    for context in [
        "queue(()=>target());",
        "queue(function(){target();});",
        "consume(class{[key]=target();});",
        "consume(class{#value=target();});",
    ] {
        let source = format!(
            "export function target(){{}}\nexport function outer(){{{context}\n/* direct */target(); function nested(){{target();}}}}"
        );
        let output = run(&source);
        let document = output.document();
        let outer = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "outer")
            .unwrap();
        let start =
            u64::try_from(source.find(context).unwrap() + context.find("target()").unwrap())
                .unwrap();
        check_site_call(
            document,
            source.as_bytes(),
            start,
            start + 6,
            "target",
            SITE_CALL_MARKER,
        );
        let site = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 6
            })
            .unwrap();
        assert_eq!(site.enclosing, Some(outer.id), "{context}");
        check_call(
            &output,
            &source,
            "outer",
            "target",
            source.find("/* direct */target()").unwrap() + "/* direct */".len(),
        );
        check_call(
            &output,
            &source,
            "nested",
            "target",
            source.rfind("target()").unwrap(),
        );
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::Calls)
                .count(),
            3,
            "{context}"
        );
        let functions: std::collections::BTreeSet<_> = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .map(|entity| entity.canonical_name.as_str())
            .collect();
        assert_eq!(
            functions,
            std::collections::BTreeSet::from(["nested", "outer", "target"]),
            "{context}"
        );
        assert!(
            document
                .entities
                .iter()
                .all(|entity| entity.kind != EntityKind::Closure)
        );
    }
}

#[test]
fn callback_shadowing_and_any_written_rebinding_withhold_the_module_callee() {
    for body in [
        "queue((target)=>target());",
        "queue(({target})=>target());",
        "queue(([target])=>target());",
        "queue((target=other)=>target());",
        "queue((...target)=>target());",
        "queue(()=>{const target=other;return target()});",
        "queue(()=>{var target=other;return target()});",
        "queue(()=>{target=other;return target()});",
        "queue(()=>target()); function later(){target=other}",
        "queue(()=>target()); target=other;",
        "queue(()=>target()); target++;",
        "queue(()=>target()); ({target}=other);",
        "queue(()=>target()); for(target of other){}",
        "queue(()=>target()); eval('target=other');",
        r"queue(()=>target()); e\u0076al('target=other');",
        r"queue((t\u0061rget)=>target());",
        "queue(()=>target()); namespace nested { export const value=1 }",
    ] {
        let source = format!("export function target(){{}} {body}");
        let output = run(&source);
        let document = output.document();
        let targets: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Function && entity.canonical_name == "target"
            })
            .map(|entity| entity.id)
            .collect();
        assert_eq!(
            targets.len(),
            1,
            "module function still owns its written definition: {body}"
        );
        let start = u64::try_from(source.rfind("target()").unwrap()).unwrap();
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 6
            })
            .collect();
        assert!(!sites.is_empty(), "written use remains observable: {body}");
        for site in sites {
            assert!(
                !matches!(
                    site.syntax_kind.as_str(),
                    DIRECT_CALL_MARKER | SITE_CALL_MARKER
                ),
                "{body}"
            );
            assert!(
                !matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbol == targets[0]),
                "{body}"
            );
        }
        assert!(
            !document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(targets[0])
            }),
            "{body}"
        );
    }
}

#[test]
fn callback_callee_artifact_replay_checks_source_instance_and_required_fact_floor() {
    let source = "export function target(){} queue(()=>target());";
    let provider = Arc::new(provider());
    let case = case();
    let analyzer = analyzer(&provider, case);
    let fixture = Fixture::new(case, source.as_bytes());
    let wide = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &wide);
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let start = u64::try_from(source.rfind("target()").unwrap()).unwrap();
    check_site_call(
        first.document(),
        source.as_bytes(),
        start,
        start + 6,
        "target",
        SITE_CALL_MARKER,
    );
    let next = fixture.next_generation();
    let replay_request = request(&next.snapshot, &next.source, case, &wide);
    let replay = analyzer
        .analyze_from_artifact(
            &replay_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let fresh = analyze(&analyzer, &replay_request, &ExtensionSupport::default());
    assert_eq!(replay.document(), fresh.document());
    check_site_call(
        replay.document(),
        source.as_bytes(),
        start,
        start + 6,
        "target",
        SITE_CALL_MARKER,
    );
    let changed = Fixture::new(
        case,
        b"export function target(){} queue((target)=>target());",
    );
    let changed_request = request(&changed.snapshot, &changed.source, case, &wide);
    assert!(
        analyzer
            .analyze_from_artifact(
                &changed_request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .is_err()
    );
    let foreign_provider = Arc::new(super::provider());
    let foreign_analyzer = super::analyzer(&foreign_provider, case);
    assert!(
        foreign_analyzer
            .analyze_from_artifact(
                &initial,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .is_err()
    );
    let cancellation = Cancellation::new();
    assert!(cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest));
    assert!(matches!(
        analyzer.prepare_artifact(&initial, &cancellation),
        Err(AdapterError::Cancelled { .. })
    ));
    let required = artifact.required_syntax_fact_count(&deadline()).unwrap();
    assert!(required > 1);
    assert!(artifact.syntax_fact_count() > required);
    let limited = |records| {
        let stream = rootlight_adapter_sdk::StreamLimits::new(
            128,
            records,
            16 * 1024 * 1024,
            128,
            128 * 1024,
            4 * 1024 * 1024,
            rootlight_adapter_sdk::BatchThresholds::new(
                128.min(records),
                1024 * 1024,
                32,
                128 * 1024,
            )
            .unwrap(),
        )
        .unwrap();
        AnalysisLimits::new(
            wide.max_source_bytes(),
            wide.max_syntax_nodes(),
            wide.max_syntax_depth(),
            wide.max_embedded_ranges(),
            wide.max_reported_memory_bytes(),
            stream,
            wide.ir_stream().clone(),
            wide.ir().clone(),
        )
        .unwrap()
    };
    let exact = limited(required);
    let exact_request = request(&fixture.snapshot, &fixture.source, case, &exact);
    let exact_artifact = analyzer
        .prepare_artifact(&exact_request, &deadline())
        .unwrap();
    assert_eq!(
        exact_artifact
            .required_syntax_fact_count(&deadline())
            .unwrap(),
        required
    );
    assert!(!exact_artifact.syntax_partition_complete());
    let exact_output = analyzer
        .analyze_from_artifact(
            &exact_request,
            &exact_artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        exact_output.report().coverage().status(),
        CoverageStatus::Bounded
    );
    assert!(
        exact_output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-extraction-limit")
    );
    let targets: Vec<_> = exact_output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "target")
        .collect();
    assert_eq!(targets.len(), 1);
    let definition_start = u64::try_from(source.find("target()").unwrap()).unwrap();
    assert_eq!(
        exact_output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == definition_start
                    && site.source.span().end_byte() == definition_start + 6
                    && site.target
                        == (OccurrenceTarget::Resolved {
                            symbol: targets[0].id,
                        })
            })
            .count(),
        1
    );
    assert!(!exact_output.document().occurrences.iter().any(|site| {
        site.role == OccurrenceRole::CallSite
            && matches!(
                site.syntax_kind.as_str(),
                DIRECT_CALL_MARKER | SITE_CALL_MARKER
            )
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
    }));
    assert!(
        !exact_output
            .document()
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
    let short = limited(required - 1);
    let short_request = request(&fixture.snapshot, &fixture.source, case, &short);
    assert!(
        matches!(analyzer.prepare_artifact(&short_request, &deadline()),
        Err(AdapterError::Sink(rootlight_adapter_sdk::SinkError::StreamLimit {
            resource: rootlight_adapter_sdk::ResourceKind::RequiredSyntaxFacts, observed, limit
        })) if observed == required && limit == required - 1)
    );
}

#[test]
fn callback_callee_utf16_preserves_physical_name_bytes_and_decoded_spelling_hash() {
    let source = "// \u{3c0} \u{1f9ed}\nexport function target(){} queue(()=>target());";
    let start = source.rfind("target()").unwrap();
    for (encoding, little_endian) in [("utf-16le", true), ("utf-16be", false)] {
        let mut raw = if little_endian {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for unit in source.encode_utf16() {
            raw.extend_from_slice(&if little_endian {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        let case = case();
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, &raw);
        let budget = limits();
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(case),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(case.generated);
        let output = analyze(&analyzer, &request, &ExtensionSupport::default());
        let physical_start = u64::try_from(2 + source[..start].encode_utf16().count() * 2).unwrap();
        let physical_end = physical_start + 12;
        let sites: Vec<_> = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && matches!(
                        site.syntax_kind.as_str(),
                        DIRECT_CALL_MARKER | SITE_CALL_MARKER
                    )
                    && site.source.span().start_byte() == physical_start
                    && site.source.span().end_byte() == physical_end
            })
            .collect();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        assert_eq!(site.syntax_kind, SITE_CALL_MARKER);
        let target = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "target")
            .unwrap();
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: target.id }
        );
        assert_eq!(site.source.content_hash(), content_hash(&raw));
        assert_eq!(site.source.repository(), fixture.source.repository());
        assert_eq!(site.source.generation(), fixture.source.generation());
        assert_eq!(site.source.span().file(), fixture.source.span().file());
        assert_eq!(site.syntactic_text_hash, content_hash(b"target"));
        assert_ne!(
            site.syntactic_text_hash,
            content_hash(
                &raw[usize::try_from(physical_start).unwrap()
                    ..usize::try_from(physical_end).unwrap()]
            )
        );
        check_site_call_evidence(output.document(), site, target.id);
    }
}

#[test]
fn explicit_ranges_and_recovery_do_not_supply_callback_binding_authority() {
    let source = "export function target(){} queue(()=>target());";
    let case = case();
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case);
    let fixture = Fixture::new(case, source.as_bytes());
    let budget = limits();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(case),
        EncodingId::utf8(),
        vec![IncludedRange::new(fixture.source.span(), language(case))],
        AnalysisTier::TierD,
        build_context(),
        &budget,
    )
    .unwrap()
    .with_generated_status(case.generated);
    let output = analyze(&analyzer, &request, &ExtensionSupport::default());
    assert!(!output.document().occurrences.iter().any(|site| {
        site.role == OccurrenceRole::CallSite
            && matches!(
                site.syntax_kind.as_str(),
                DIRECT_CALL_MARKER | SITE_CALL_MARKER
            )
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
    }));
    assert!(
        !output
            .document()
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
    for malformed in [
        "export function target(){} queue(()=>target(",
        "export function target( queue(()=>target());",
    ] {
        let result = run(malformed);
        assert!(!result.document().occurrences.iter().any(|site| {
            matches!(
                site.syntax_kind.as_str(),
                DIRECT_CALL_MARKER | SITE_CALL_MARKER
            ) && matches!(site.target, OccurrenceTarget::Resolved { .. })
        }));
        assert!(
            !result
                .document()
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls)
        );
    }
}

#[test]
fn callback_callee_bom_requires_the_complete_clean_native_source() {
    let source = "\u{feff}// π 🧭\nexport function target(){} queue(()=>target());";
    let start = u64::try_from(source.rfind("target()").unwrap()).unwrap();
    let output = run(source);
    check_site_call(
        output.document(),
        source.as_bytes(),
        start,
        start + 6,
        "target",
        SITE_CALL_MARKER,
    );
    let site = output
        .document()
        .occurrences
        .iter()
        .find(|site| {
            matches!(
                site.syntax_kind.as_str(),
                DIRECT_CALL_MARKER | SITE_CALL_MARKER
            ) && site.source.span().start_byte() == start
        })
        .unwrap();
    assert_eq!(site.syntactic_text_hash, content_hash(b"target"));

    let case = case();
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case);
    let fixture = Fixture::new(case, source.as_bytes());
    let budget = limits();
    for range_start in [0, 3] {
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(case),
            EncodingId::utf8(),
            vec![IncludedRange::new(
                SourceSpan::new(
                    fixture.source.span().file(),
                    range_start,
                    u64::try_from(source.len()).unwrap(),
                )
                .unwrap(),
                language(case),
            )],
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(case.generated);
        let partial = analyze(&analyzer, &request, &ExtensionSupport::default());
        assert!(!partial.document().occurrences.iter().any(|site| {
            site.source.span().start_byte() == start
                && site.source.span().end_byte() == start + 6
                && matches!(
                    site.syntax_kind.as_str(),
                    DIRECT_CALL_MARKER | SITE_CALL_MARKER
                )
                && matches!(site.target, OccurrenceTarget::Resolved { .. })
        }));
        if range_start == 3 {
            assert!(!partial.document().occurrences.iter().any(|site| {
                site.source.span().start_byte() == start
                    && matches!(
                        site.syntax_kind.as_str(),
                        DIRECT_CALL_MARKER | SITE_CALL_MARKER
                    )
            }));
        }
        assert!(!partial.document().relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref().is_some_and(|source| {
                    source.span().start_byte() == start && source.span().end_byte() == start + 6
                })
        }));
    }

    let shadowed = "\u{feff}export function target(){} queue((target)=>target());";
    let result = run(shadowed);
    let start = u64::try_from(shadowed.rfind("target()").unwrap()).unwrap();
    let module_target = result
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "target")
        .unwrap()
        .id;
    assert!(result.document().occurrences.iter().any(|site| {
        site.source.span().start_byte() == start
            && site.source.span().end_byte() == start + 6
            && !matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbol == module_target)
    }));
    assert!(!result.document().occurrences.iter().any(|site| {
        site.source.span().start_byte() == start
            && matches!(
                site.syntax_kind.as_str(),
                DIRECT_CALL_MARKER | SITE_CALL_MARKER
            )
    }));
}
