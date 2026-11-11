//! Direct module function calls require native binding and write-absence proof.
//! Public regressions retain the authored call leaf through normalized identity.

use super::*;
use rootlight_ir::{FactRef, derive_relation_record_id};

const VUE: &str = include_str!("../fixtures/typescript_calls/vue-util.ts");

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

fn callback_callee(
    document: &rootlight_ir::NormalizedIrDocument,
    raw: &[u8],
    start: u64,
    end: u64,
    name: &str,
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
                && site.syntax_kind == "typescript.direct_module_call.call"
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    assert_eq!(sites.len(), 1);
    let site = sites[0];
    assert_eq!(
        site.target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
    assert_eq!(site.source.content_hash(), content_hash(raw));
    assert_eq!(
        &raw[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()],
        name.as_bytes()
    );
    assert!(!document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Calls
            && edge.evidence.source.as_ref() == Some(&site.source)
    }));
    assert!(document.skipped_regions.iter().any(|gap| {
        gap.domain == rootlight_ir::FactDomain::Relations
            && gap.detail == "typescript-direct-module-call-caller-unavailable"
            && gap.source == site.source
    }));
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.detail == "typescript-direct-module-call-binding-unavailable"
            && gap.source == site.source
    }));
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
    let target = callback_callee(
        output.document(),
        VUE_CALLBACK_ORIGINAL,
        1131,
        1144,
        "assertCodegen",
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
        callback_callee(
            output.document(),
            source.as_bytes(),
            start,
            start + 6,
            "target",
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
            assert_ne!(
                site.syntax_kind, "typescript.direct_module_call.call",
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
    callback_callee(
        first.document(),
        source.as_bytes(),
        start,
        start + 6,
        "target",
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
    callback_callee(
        replay.document(),
        source.as_bytes(),
        start,
        start + 6,
        "target",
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
    let source = "export function target(){} queue(()=>target());";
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
        let physical_start = u64::try_from(2 + start * 2).unwrap();
        let physical_end = physical_start + 12;
        let sites: Vec<_> = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.syntax_kind == "typescript.direct_module_call.call"
                    && site.source.span().start_byte() == physical_start
                    && site.source.span().end_byte() == physical_end
            })
            .collect();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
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
        assert_eq!(site.syntactic_text_hash, content_hash(b"target"));
        assert_ne!(
            site.syntactic_text_hash,
            content_hash(
                &raw[usize::try_from(physical_start).unwrap()
                    ..usize::try_from(physical_end).unwrap()]
            )
        );
        assert!(output.document().skipped_regions.iter().any(|gap| {
            gap.detail == "typescript-direct-module-call-caller-unavailable"
                && gap.source == site.source
        }));
        assert!(!output.document().relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source)
        }));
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
            && site.syntax_kind == "typescript.direct_module_call.call"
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
            site.syntax_kind == "typescript.direct_module_call.call"
                && matches!(site.target, OccurrenceTarget::Resolved { .. })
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
    callback_callee(
        output.document(),
        source.as_bytes(),
        start,
        start + 6,
        "target",
    );
    let site = output
        .document()
        .occurrences
        .iter()
        .find(|site| {
            site.syntax_kind == "typescript.direct_module_call.call"
                && site.source.span().start_byte() == start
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
                && site.syntax_kind == "typescript.direct_module_call.call"
                && matches!(site.target, OccurrenceTarget::Resolved { .. })
        }));
        if range_start == 3 {
            assert!(!partial.document().occurrences.iter().any(|site| {
                site.source.span().start_byte() == start
                    && site.syntax_kind == "typescript.direct_module_call.call"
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
            && site.syntax_kind == "typescript.direct_module_call.call"
    }));
}
