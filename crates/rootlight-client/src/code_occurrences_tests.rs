//! Exact-field transport cannot collapse roles, crop candidate vectors or borrow another producer.

use super::code_occurrences::*;
use super::*;
use crate::tests::test_source;

fn fact(value: u8) -> Option<common::FactId> {
    Some(common::FactId {
        value: vec![value; 20],
    })
}
fn symbol(value: u8) -> common::SymbolId {
    common::SymbolId {
        value: vec![value; 20],
    }
}
fn hash(value: u8) -> Option<common::ContentHash> {
    Some(common::ContentHash {
        value: vec![value; 32],
    })
}
fn fixture() -> (SourceReference, daemon::CodeOccurrencesResponse) {
    let source = test_source(4, 60, 63);
    let wire = source_reference_to_wire(&source);
    let producer = daemon::SourceOccurrenceProducer {
        id: fact(9),
        repository: wire.repository.clone(),
        generation: wire.generation.clone(),
        producer_kind: "parser".to_owned(),
        producer_name: "fixture".to_owned(),
        producer_version: "1.0".to_owned(),
        configuration_hash: hash(10),
        binary_digest: hash(11),
        frontend_version: Some("native".to_owned()),
        language: "typescript".to_owned(),
        tier: daemon::FirstSliceAnalysisTier::FirstSliceTierB as i32,
        build_context_digest: hash(12),
        rule: Some("source-field".to_owned()),
    };
    let occurrences = [(1, 3), (2, 6), (3, 1)]
        .into_iter()
        .map(|(id, role)| daemon::SourceOccurrence {
            id: fact(id),
            repository: wire.repository.clone(),
            generation: wire.generation.clone(),
            file: wire.file.clone(),
            source: Some(wire.clone()),
            role,
            enclosing: Some(symbol(7)),
            target: Some(daemon::SourceOccurrenceTarget {
                target: Some(if role == 1 {
                    daemon::source_occurrence_target::Target::Resolved(symbol(8))
                } else {
                    daemon::source_occurrence_target::Target::Candidates(
                        daemon::SourceOccurrenceCandidates {
                            symbols: vec![symbol(20), symbol(21), symbol(22)],
                            total_count: 3,
                            completeness: 1,
                        },
                    )
                }),
            }),
            syntactic_text_hash: hash(13),
            syntax_kind: "typescript.import_name.reference".to_owned(),
            provenance: fact(9),
            confidence: 850,
            evidence: Some(daemon::SourceOccurrenceEvidence {
                source: Some(wire.clone()),
                derivation: Vec::new(),
            }),
        })
        .collect();
    let response = daemon::CodeOccurrencesResponse {
        schema_version: Some(first_slice_schema()),
        repository: wire.repository.clone(),
        generation: wire.generation.clone(),
        source: Some(wire),
        occurrences,
        provenance: vec![producer],
        completeness: Some(daemon::FirstSliceCompleteness {
            state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessComplete as i32,
            limiting_resources: Vec::new(),
            continuation:
                daemon::FirstSliceContinuationAvailability::FirstSliceContinuationNotApplicable
                    as i32,
            guidance: Vec::new(),
        }),
        usage: Some(daemon::SourceOccurrencesUsage {
            rows: 16,
            results: 3,
            source_bytes: 0,
            memory_upper_bytes: 8192,
            json_bytes: 4096,
            estimated_tokens: 4096,
            elapsed_micros: 10,
        }),
        total_response_memory_bytes: 16384,
    };
    (source, response)
}

fn parse(
    response: daemon::CodeOccurrencesResponse,
    source: &SourceReference,
) -> Result<CodeOccurrencesResult, ClientError> {
    super::code_occurrences::parse_response(
        response,
        source,
        None,
        RequestOptions::new(),
        rootlight_protocol::CODE_OCCURRENCES_PROTOCOL_MINOR,
    )
}

#[test]
fn exact_field_keeps_reference_import_and_local_definition_with_all_overloads() {
    let (source, response) = fixture();
    let result = parse(response, &source).unwrap();
    assert_eq!(result.occurrences.len(), 3);
    for row in &result.occurrences[..2] {
        let OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness,
        } = &row.target
        else {
            panic!("retained group")
        };
        assert_eq!(symbols.len(), 3);
        assert_eq!(*total_count, 3);
        assert_eq!(*completeness, CoverageStatus::Complete);
    }
    assert!(
        matches!(result.occurrences[2].target,OccurrenceTarget::Resolved{symbol} if symbol==SymbolId::from_bytes([8;20]))
    );
    assert_eq!(result.provenance.len(), 1);
}

#[test]
fn retained_bounded_and_unresolved_targets_do_not_change_query_completion() {
    let (source, mut response) = fixture();
    if let Some(daemon::source_occurrence_target::Target::Candidates(group)) =
        &mut response.occurrences[0].target.as_mut().unwrap().target
    {
        group.total_count = 7;
        group.completeness = 2;
    }
    response.occurrences[1].target = Some(daemon::SourceOccurrenceTarget {
        target: Some(
            daemon::source_occurrence_target::Target::UnresolvedTextHash(common::ContentHash {
                value: vec![30; 32],
            }),
        ),
    });
    let result = parse(response, &source).unwrap();
    assert!(
        matches!(&result.occurrences[0].target,OccurrenceTarget::Candidates {symbols,total_count:7,completeness:CoverageStatus::Bounded} if symbols.len()==3)
    );
    assert!(matches!(
        result.occurrences[1].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert_eq!(result.completeness.state, ResultCompletenessState::Complete);
}

#[test]
fn advisory_line_hint_does_not_replace_exact_geometry() {
    let (source, mut response) = fixture();
    response.source.as_mut().unwrap().start_line = Some(100);
    response.source.as_mut().unwrap().end_line = Some(100);
    assert!(parse(response, &source).is_ok());
}

#[test]
fn forged_geometry_roles_targets_producer_closure_and_usage_are_rejected() {
    for mutation in [
        "hash",
        "span",
        "repository",
        "generation",
        "role",
        "candidate_count",
        "candidate_duplicate",
        "candidate_order",
        "missing_producer",
        "foreign_producer",
        "duplicate_occurrence",
        "confidence",
        "partial_execution",
        "memory",
    ] {
        let (source, mut response) = fixture();
        match mutation {
            "hash" => {
                response.occurrences[0]
                    .source
                    .as_mut()
                    .unwrap()
                    .content_hash = hash(99)
            }
            "span" => response.occurrences[0].source.as_mut().unwrap().end_byte += 1,
            "repository" => {
                response.repository = Some(common::RepositoryId {
                    value: vec![99; 16],
                })
            }
            "generation" => {
                response.generation = Some(common::GenerationId {
                    value: vec![99; 20],
                })
            }
            "role" => response.occurrences[0].role = 99,
            "candidate_count" | "candidate_duplicate" | "candidate_order" => {
                let Some(daemon::source_occurrence_target::Target::Candidates(group)) =
                    &mut response.occurrences[0].target.as_mut().unwrap().target
                else {
                    unreachable!()
                };
                match mutation {
                    "candidate_count" => group.total_count = 4,
                    "candidate_duplicate" => group.symbols[1] = group.symbols[0].clone(),
                    _ => group.symbols.swap(0, 1),
                }
            }
            "missing_producer" => response.provenance.clear(),
            "foreign_producer" => {
                response.provenance[0].generation = Some(common::GenerationId {
                    value: vec![99; 20],
                })
            }
            "duplicate_occurrence" => {
                response.occurrences[1].id = response.occurrences[0].id.clone()
            }
            "confidence" => response.occurrences[0].confidence = 1001,
            "partial_execution" => {
                response.completeness.as_mut().unwrap().state =
                    daemon::FirstSliceCompletenessState::FirstSliceCompletenessTruncated as i32
            }
            _ => response.total_response_memory_bytes = 1,
        }
        assert!(parse(response, &source).is_err(), "{mutation}");
    }
}

#[test]
fn new_feature_gates_do_not_reject_old_ordinary_requests() {
    let (source, _) = fixture();
    let request = super::code_occurrences::build_request(&source, None).unwrap();
    assert!(matches!(
        ensure_request_supported(&request, 30),
        Err(ClientError::ProtocolFeatureUnavailable)
    ));
    assert!(ensure_request_supported(&request, 31).is_ok());
    assert!(ensure_request_capability(&request, &["code.locate.v1".to_owned()]).is_err());
    assert!(ensure_request_capability(&request, &["code.occurrences.v1".to_owned()]).is_ok());
    let old = daemon::request_envelope::Request::CodeLocate(daemon::CodeLocateRequest::default());
    assert!(ensure_request_supported(&old, 30).is_ok());
    assert!(ensure_request_capability(&old, &[]).is_ok());
}

fn admitted_options(change: impl FnOnce(&mut EffectiveBudgetLimits)) -> RequestOptions {
    let mut limits = EffectiveBudgetLimits {
        rows: 100,
        edges: 1,
        results: 3,
        source_bytes: 1,
        json_bytes: 4096,
        estimated_tokens: 4096,
        memory_bytes: 16_384,
        duration: Duration::from_millis(500),
        depth: None,
        paths: None,
    };
    change(&mut limits);
    RequestOptions::new().with_effective_budget(EffectiveBudget::new(limits).unwrap())
}

fn parse_counting_typed_reserves(
    value: daemon::CodeOccurrencesResponse,
    source: &SourceReference,
    options: RequestOptions,
    counter: &std::cell::Cell<usize>,
) -> Result<CodeOccurrencesResult, ClientError> {
    super::code_occurrences::parse_response_after_admission(
        value,
        source,
        None,
        options,
        rootlight_protocol::CODE_OCCURRENCES_PROTOCOL_MINOR,
        || counter.set(counter.get() + 1),
    )
}

#[test]
fn cheap_usage_actual_counts_and_effective_caps_refuse_before_typed_reserves() {
    let counter = std::cell::Cell::new(0);
    let (source, value) = fixture();
    assert!(
        parse_counting_typed_reserves(value, &source, admitted_options(|_| {}), &counter).is_ok()
    );
    assert_eq!(counter.get(), 1);
    for mutation in [
        "missing_usage",
        "zero_rows",
        "zero_json",
        "wrong_tokens",
        "actual_count",
        "extra_producers",
        "duplicate_producer",
        "duplicate_occurrence",
        "global_results",
        "global_rows",
        "effective_results",
        "effective_rows",
        "effective_json",
        "effective_tokens",
        "effective_memory",
        "effective_duration",
    ] {
        let (source, mut value) = fixture();
        let mut options = admitted_options(|_| {});
        match mutation {
            "missing_usage" => value.usage = None,
            "zero_rows" => value.usage.as_mut().unwrap().rows = 0,
            "zero_json" => {
                let usage = value.usage.as_mut().unwrap();
                usage.json_bytes = 0;
                usage.estimated_tokens = 0;
            }
            "wrong_tokens" => value.usage.as_mut().unwrap().estimated_tokens = 1,
            "actual_count" => value.usage.as_mut().unwrap().results = 1,
            "extra_producers" => value.provenance = vec![value.provenance[0].clone(); 4],
            "duplicate_producer" => value.provenance = vec![value.provenance[0].clone(); 2],
            "duplicate_occurrence" => value.occurrences[1].id = value.occurrences[0].id.clone(),
            "global_results" => {
                let count = usize::try_from(MAX_FIRST_SLICE_BUDGET_RESULTS)
                    .unwrap()
                    .checked_add(1)
                    .unwrap();
                value.occurrences = vec![value.occurrences[0].clone(); count];
                let usage = value.usage.as_mut().unwrap();
                usage.results = value.occurrences.len() as u64;
                usage.rows = usage.results + 1;
                options = RequestOptions::new();
            }
            "global_rows" => value.usage.as_mut().unwrap().rows = MAX_FIRST_SLICE_BUDGET_ROWS + 1,
            "effective_results" => options = admitted_options(|limits| limits.results = 2),
            "effective_rows" => options = admitted_options(|limits| limits.rows = 15),
            "effective_json" => options = admitted_options(|limits| limits.json_bytes = 4095),
            "effective_tokens" => {
                options = admitted_options(|limits| limits.estimated_tokens = 4095)
            }
            "effective_memory" => options = admitted_options(|limits| limits.memory_bytes = 8192),
            _ => options = admitted_options(|limits| limits.duration = Duration::from_micros(9)),
        }
        counter.set(0);
        assert!(
            parse_counting_typed_reserves(value, &source, options, &counter).is_err(),
            "{mutation}"
        );
        assert_eq!(
            counter.get(),
            0,
            "{mutation} reached a typed reserve/conversion"
        );
    }
}

#[test]
fn nested_wire_sizes_and_forged_small_headers_refuse_before_typed_reserves() {
    let counter = std::cell::Cell::new(0);
    for mutation in [
        "candidate_rows",
        "evidence_vector",
        "syntax_text",
        "producer_text",
        "malformed_id",
        "underreported_payload",
        "wire_vector_capacity",
        "id_capacity",
        "completion_capacity",
    ] {
        let (source, mut value) = fixture();
        match mutation {
            "candidate_rows" => {
                let Some(daemon::source_occurrence_target::Target::Candidates(group)) =
                    &mut value.occurrences[0].target.as_mut().unwrap().target
                else {
                    unreachable!()
                };
                group.symbols = (1..=20).map(symbol).collect();
                group.total_count = 20;
            }
            "evidence_vector" => {
                value.occurrences[0].evidence.as_mut().unwrap().derivation = vec![
                        daemon::SourceOccurrenceFactRef {
                            identity: Some(daemon::source_occurrence_fact_ref::Identity::Fact(
                                common::FactId { value: vec![1; 20] }
                            ))
                        };
                        1024
                    ]
            }
            "syntax_text" => value.occurrences[0].syntax_kind = "x".repeat(16_384),
            "producer_text" => value.provenance[0].producer_name = "x".repeat(16_384),
            "malformed_id" => value.occurrences[0].id.as_mut().unwrap().value.push(1),
            "underreported_payload" => {
                let usage = value.usage.as_mut().unwrap();
                usage.json_bytes = 1;
                usage.estimated_tokens = 1;
            }
            "wire_vector_capacity" => value.occurrences.reserve_exact(1024),
            "id_capacity" => value.occurrences[0]
                .id
                .as_mut()
                .unwrap()
                .value
                .reserve_exact(32_768),
            _ => value
                .completeness
                .as_mut()
                .unwrap()
                .guidance
                .reserve_exact(32_768),
        }
        counter.set(0);
        assert!(
            parse_counting_typed_reserves(value, &source, admitted_options(|_| {}), &counter)
                .is_err(),
            "{mutation}"
        );
        assert_eq!(
            counter.get(),
            0,
            "{mutation} reached a typed reserve/conversion"
        );
    }
}
