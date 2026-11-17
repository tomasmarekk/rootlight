//! Exact-field executor proof preserves intact targets and exercises final public budgets.

use super::*;
use rootlight_mcp_contract::code_occurrences as contract;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ObservedCodeOccurrences {
    pub(super) source: client::SourceReference,
    pub(super) roles: Option<Vec<client::OccurrenceRole>>,
}

fn response(candidate_count: u8) -> client::CodeOccurrencesResult {
    let source = source_reference_without_lines(60, 63);
    let producer = FactId::from_bytes([9; 20]);
    let targets = (1..=candidate_count)
        .map(|value| SymbolId::from_bytes([value; 20]))
        .collect::<Vec<_>>();
    let occurrences = [
        (10, client::OccurrenceRole::Reference),
        (11, client::OccurrenceRole::ImportUse),
        (12, client::OccurrenceRole::Definition),
    ]
    .into_iter()
    .map(|(id, role)| client::SourceOccurrence {
        id: FactId::from_bytes([id; 20]),
        repository: repository(),
        generation: generation(),
        file: file(),
        source: source.clone(),
        role,
        enclosing: Some(SymbolId::from_bytes([40; 20])),
        target: if role == client::OccurrenceRole::Definition {
            client::OccurrenceTarget::Resolved {
                symbol: SymbolId::from_bytes([41; 20]),
            }
        } else {
            client::OccurrenceTarget::Candidates {
                symbols: targets.clone(),
                total_count: u64::from(candidate_count),
                completeness: client::CoverageStatus::Complete,
            }
        },
        syntactic_text_hash: content_hash(),
        syntax_kind: "typescript.import_name.reference".to_owned(),
        provenance: producer,
        confidence: 850,
        evidence: client::OccurrenceEvidence {
            source: Some(source.clone()),
            derivation: Vec::new(),
        },
    })
    .collect();
    client::CodeOccurrencesResult {
        repository: repository(),
        generation: generation(),
        source,
        occurrences,
        provenance: vec![client::OccurrenceProducer {
            id: producer,
            repository: repository(),
            generation: generation(),
            producer_kind: "parser".to_owned(),
            producer_name: "fixture".to_owned(),
            producer_version: "1.0".to_owned(),
            configuration_hash: content_hash(),
            binary_digest: content_hash(),
            frontend_version: Some("fixture-native".to_owned()),
            language: "typescript".to_owned(),
            tier: client::AnalysisTier::TierB,
            build_context_digest: content_hash(),
            rule: Some("native-field".to_owned()),
        }],
        completeness: complete_client_result(),
        usage: client::SourceOccurrencesUsage {
            rows: 512,
            results: 3,
            source_bytes: 0,
            memory_upper_bytes: 128 * 1024,
            json_bytes: 24_000,
            estimated_tokens: 24_000,
            elapsed_micros: 10,
        },
        total_response_memory_bytes: 256 * 1024,
    }
}

fn arguments() -> Value {
    json!({"source":client_source_ref(&response(3).source).unwrap(),"budget":{"max_tokens":16000}})
}
fn success(output: Map<String, Value>) -> contract::CodeOccurrencesEnvelope {
    let wire = Value::Object(output);
    let contract::CodeOccurrencesOutput::Success(value) =
        serde_json::from_value(wire.clone()).unwrap()
    else {
        panic!("success")
    };
    let request: contract::CodeOccurrencesInput = serde_json::from_value(arguments()).unwrap();
    assert!(value.is_valid_for(&request));
    assert_eq!(
        value.usage.json_bytes,
        serde_json::to_vec(&wire).unwrap().len() as u64
    );
    assert_eq!(
        value.usage.estimated_tokens,
        rootlight_mcp_contract::accounting::estimate_tokens(
            serde_json::to_vec(&wire).unwrap().len()
        )
    );
    value
}

#[tokio::test]
async fn exact_field_uses_one_ordinary_port_call_and_preserves_all_roles_and_overload_ids() {
    let original = response(3);
    let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(original.clone())));
    let output = success(
        execute(
            &harness.executor,
            VerticalTool::CodeOccurrences,
            arguments(),
        )
        .await
        .unwrap(),
    );
    assert_eq!(output.data.occurrences.len(), 3);
    assert_eq!(output.data.provenance.len(), 1);
    for (actual, expected) in output.data.occurrences.iter().zip(&original.occurrences) {
        assert_eq!(actual.id, expected.id);
        assert_eq!(actual.enclosing, expected.enclosing);
        assert_eq!(actual.confidence, expected.confidence);
        assert_eq!(actual.provenance, expected.provenance);
        assert_eq!(actual.syntax_kind, expected.syntax_kind);
        if let client::OccurrenceTarget::Candidates {
            symbols,
            total_count,
            ..
        } = &expected.target
        {
            let contract::OccurrenceTarget::Candidates {
                symbols: actual,
                total_count: count,
                ..
            } = &actual.target
            else {
                panic!("group")
            };
            assert_eq!(actual, symbols);
            assert_eq!(count, total_count);
        }
    }
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
    let ObservedCall::CodeOccurrences(call) = harness.only_call() else {
        panic!("exact source route")
    };
    assert_eq!(call.request.source, original.source);
    assert!(call.request.roles.is_none());
}

#[tokio::test]
async fn explicit_16000_reaches_internal_projection_then_final_budget_without_cropping() {
    let original = response(64);
    let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(original)));
    let output = success(
        execute(
            &harness.executor,
            VerticalTool::CodeOccurrences,
            arguments(),
        )
        .await
        .unwrap(),
    );
    for row in &output.data.occurrences[..2] {
        let contract::OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness,
        } = &row.target
        else {
            panic!("complete retained group")
        };
        assert_eq!(symbols.len(), 64);
        assert_eq!(*total_count, 64);
        assert_eq!(*completeness, rootlight_ir::CoverageStatus::Complete);
    }
    assert!(output.usage.estimated_tokens <= 16000);
    let ObservedCall::CodeOccurrences(call) = harness.only_call() else {
        panic!("ordinary exact source query")
    };
    assert!(
        call.options
            .effective_budget()
            .unwrap()
            .limits()
            .estimated_tokens
            > 16000
    );
    let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(response(64))));
    let mut low = arguments();
    low["budget"]["max_tokens"] = json!(100);
    assert!(
        execute(&harness.executor, VerticalTool::CodeOccurrences, low)
            .await
            .is_err()
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn invalid_source_shape_and_unknown_roles_do_not_reach_the_port() {
    for change in ["unknown_role", "duplicate_role", "invalid_span"] {
        let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(response(3))));
        let mut input = arguments();
        match change {
            "unknown_role" => input["roles"] = json!(["future_role"]),
            "duplicate_role" => input["roles"] = json!(["reference", "reference"]),
            _ => input["source"]["span"]["end_byte"] = json!(59),
        }
        assert!(
            execute(&harness.executor, VerticalTool::CodeOccurrences, input)
                .await
                .is_err(),
            "{change}"
        );
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn foreign_geometry_missing_producer_and_partial_groups_fail_public_projection() {
    for change in [
        "geometry",
        "missing_producer",
        "duplicate_candidate",
        "wrong_count",
        "usage_count",
        "extra_producers",
        "partial_execution",
    ] {
        let mut result = response(3);
        match change {
            "geometry" => result.source = source_reference_without_lines(60, 64),
            "missing_producer" => result.provenance.clear(),
            "usage_count" => result.usage.results = 1,
            "extra_producers" => {
                result.provenance = vec![result.provenance[0].clone(); 4];
            }
            "duplicate_candidate" | "wrong_count" => {
                let client::OccurrenceTarget::Candidates {
                    symbols,
                    total_count,
                    ..
                } = &mut result.occurrences[0].target
                else {
                    unreachable!()
                };
                if change == "wrong_count" {
                    *total_count = 4
                } else {
                    symbols[1] = symbols[0];
                }
            }
            _ => result.completeness.state = client::ResultCompletenessState::Indeterminate,
        }
        let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(result)));
        assert!(
            execute(
                &harness.executor,
                VerticalTool::CodeOccurrences,
                arguments()
            )
            .await
            .is_err(),
            "{change}"
        );
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn nontraversal_source_and_graph_budget_dimensions_reach_the_daemon_intact() {
    let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(response(3))));
    let mut input = arguments();
    input["budget"]["max_source_bytes"] = json!(1);
    input["budget"]["max_traversal_facts"] = json!(1);
    input["budget"]["max_depth"] = json!(1);
    input["budget"]["max_paths"] = json!(1);
    let output = success(
        execute(&harness.executor, VerticalTool::CodeOccurrences, input)
            .await
            .unwrap(),
    );
    assert_eq!(output.usage.edges, 0);
    assert_eq!(output.usage.source_bytes, 0);
    let ObservedCall::CodeOccurrences(call) = harness.only_call() else {
        panic!("exact query")
    };
    let limits = call.options.effective_budget().unwrap().limits();
    assert_eq!(limits.source_bytes, 1);
    assert_eq!(limits.edges, 1);
    assert_eq!(limits.depth, Some(1));
    assert_eq!(limits.paths, Some(1));
}

#[tokio::test]
async fn explicit_empty_roles_remain_distinct_from_omitted_roles() {
    let mut result = response(3);
    result.occurrences.clear();
    result.provenance.clear();
    result.usage.results = 0;
    let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(result)));
    let mut input = arguments();
    input["roles"] = json!([]);
    let wire = execute(
        &harness.executor,
        VerticalTool::CodeOccurrences,
        input.clone(),
    )
    .await
    .unwrap();
    let contract::CodeOccurrencesOutput::Success(output) =
        serde_json::from_value(Value::Object(wire)).unwrap()
    else {
        panic!("success")
    };
    let input: contract::CodeOccurrencesInput = serde_json::from_value(input).unwrap();
    assert!(output.is_valid_for(&input));
    assert!(output.data.occurrences.is_empty());
    let ObservedCall::CodeOccurrences(call) = harness.only_call() else {
        panic!("exact query")
    };
    assert_eq!(call.request.roles, Some(Vec::new()));
}

#[tokio::test]
async fn exact_source_components_and_closed_role_unions_reach_the_port_without_lookup() {
    for component in [
        "repository",
        "generation",
        "file",
        "hash",
        "start",
        "end",
        "line_hint",
    ] {
        let harness = Harness::new(FakeOutcome::CodeOccurrences(Err(ClientPortError::Executor)));
        let mut input = arguments();
        match component {
            "repository" => {
                input["source"]["repository"] = json!(RepositoryId::from_bytes([90; 16]))
            }
            "generation" => {
                input["source"]["generation"] = json!(GenerationId::from_bytes([90; 20]))
            }
            "file" => input["source"]["span"]["file"] = json!(FileId::from_bytes([90; 20])),
            "hash" => input["source"]["content_hash"] = json!(ContentHash::from_bytes([90; 32])),
            "start" => input["source"]["span"]["start_byte"] = json!(61),
            "end" => input["source"]["span"]["end_byte"] = json!(64),
            _ => input["source"]["line_hint"] = json!({"start_line":4,"end_line":5}),
        }
        let expected: contract::CodeOccurrencesInput =
            serde_json::from_value(input.clone()).unwrap();
        assert!(
            execute(&harness.executor, VerticalTool::CodeOccurrences, input)
                .await
                .is_err()
        );
        let ObservedCall::CodeOccurrences(call) = harness.only_call() else {
            panic!("exact port")
        };
        assert_eq!(
            client_source_ref(&call.request.source).unwrap(),
            expected.source,
            "{component}"
        );
    }
    for roles in [
        None,
        Some(json!([])),
        Some(json!(["import_use", "reference"])),
        Some(json!(["definition"])),
        Some(json!(["read"])),
    ] {
        let harness = Harness::new(FakeOutcome::CodeOccurrences(Err(ClientPortError::Executor)));
        let mut input = arguments();
        if let Some(roles) = roles {
            input["roles"] = roles;
        }
        let expected: contract::CodeOccurrencesInput =
            serde_json::from_value(input.clone()).unwrap();
        assert!(
            execute(&harness.executor, VerticalTool::CodeOccurrences, input)
                .await
                .is_err()
        );
        let ObservedCall::CodeOccurrences(call) = harness.only_call() else {
            panic!("exact port")
        };
        let observed = call
            .request
            .roles
            .as_ref()
            .map(|roles| serde_json::to_value(roles).unwrap());
        let expected = expected.roles.map(|mut roles| {
            roles.sort_unstable();
            serde_json::to_value(roles).unwrap()
        });
        assert_eq!(observed, expected);
    }
}

#[tokio::test]
async fn result_and_duration_limits_are_admitted_and_excess_result_claims_are_refused() {
    let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(response(3))));
    let mut input = arguments();
    input["budget"]["max_results"] = json!(3);
    input["budget"]["timeout_ms"] = json!(1000);
    assert!(
        execute(&harness.executor, VerticalTool::CodeOccurrences, input)
            .await
            .is_ok()
    );
    let ObservedCall::CodeOccurrences(call) = harness.only_call() else {
        panic!("exact port")
    };
    let limits = call.options.effective_budget().unwrap().limits();
    assert_eq!(limits.results, 3);
    assert_eq!(limits.duration, Duration::from_millis(1000));
    let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(response(3))));
    let mut input = arguments();
    input["budget"]["max_results"] = json!(2);
    assert!(
        execute(&harness.executor, VerticalTool::CodeOccurrences, input)
            .await
            .is_err()
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn final_serialization_elapsed_and_cancellation_can_refuse_an_intact_measured_response() {
    let harness = Harness::new(FakeOutcome::CodeOccurrences(Ok(response(3))));
    let output = success(
        execute(
            &harness.executor,
            VerticalTool::CodeOccurrences,
            arguments(),
        )
        .await
        .unwrap(),
    );
    let mut maximums = BudgetLimits::server_ceiling().maximums();
    maximums.time_ms = 1_000;
    let limits = BudgetLimits::from_maximums(maximums);
    let started_at = Instant::now();
    let error = super::super::code_occurrences::serialize_complete(
        output.clone(),
        started_at,
        limits,
        &cancellation(),
        || Duration::from_millis(1_001),
    )
    .unwrap_err();
    assert_eq!(
        error.public_error().unwrap().code(),
        ErrorCode::BudgetExceeded
    );
    // The real serializer accepted its frozen timestamp; only the finishing
    // clock crosses the deadline. No scheduling delay is needed to expose it.
    assert!(started_at.elapsed() < Duration::from_millis(1_000));
    let (sender, receiver) = watch::channel(false);
    let cancelled = RequestCancellation { receiver };
    let error = super::super::code_occurrences::serialize_complete(
        output,
        Instant::now(),
        limits,
        &cancelled,
        || {
            sender.send(true).unwrap();
            Duration::ZERO
        },
    )
    .unwrap_err();
    assert_eq!(error.failure(), Some(ToolExecutionFailure::Executor));
}
