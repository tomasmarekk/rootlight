//! Public exact-source contracts reject forged role and target evidence before serialization.

use super::*;
use rootlight_ids::{ContentHash, FactId, FileId, GenerationId, RepositoryId, SymbolId};
use rootlight_ir::{SourceRef, SourceSpan};
use rootlight_mcp_contract::code_occurrences as contract;

fn source() -> SourceRef {
    SourceRef::new(
        RepositoryId::from_bytes([1; 16]),
        GenerationId::from_bytes([2; 20]),
        SourceSpan::new(FileId::from_bytes([3; 20]), 60, 63).unwrap(),
        ContentHash::from_bytes([4; 32]),
        None,
    )
}
pub(super) fn input() -> Value {
    json!({"source":source(),"budget":{"max_tokens":16000}})
}
pub(super) fn output() -> Value {
    let source = source();
    let producer = FactId::from_bytes([7; 20]);
    let targets = vec![
        SymbolId::from_bytes([20; 20]),
        SymbolId::from_bytes([21; 20]),
        SymbolId::from_bytes([22; 20]),
    ];
    let occurrences = [
        (8, contract::OccurrenceRole::Reference),
        (9, contract::OccurrenceRole::ImportUse),
        (10, contract::OccurrenceRole::Definition),
    ]
    .into_iter()
    .map(|(id, role)| contract::SourceOccurrence {
        id: FactId::from_bytes([id; 20]),
        repository: source.repository(),
        generation: source.generation(),
        file: source.span().file(),
        source: source.clone(),
        role,
        enclosing: Some(SymbolId::from_bytes([40; 20])),
        target: if role == contract::OccurrenceRole::Definition {
            contract::OccurrenceTarget::Resolved {
                symbol: SymbolId::from_bytes([41; 20]),
            }
        } else {
            contract::OccurrenceTarget::Candidates {
                symbols: targets.clone(),
                total_count: 3,
                completeness: rootlight_ir::CoverageStatus::Complete,
            }
        },
        syntactic_text_hash: ContentHash::from_bytes([5; 32]),
        syntax_kind: "typescript.import_name.reference".to_owned(),
        provenance: producer,
        confidence: 850,
        evidence: contract::OccurrenceEvidence {
            source: Some(source.clone()),
            derivation: Vec::new(),
        },
    })
    .collect();
    serde_json::to_value(contract::CodeOccurrencesEnvelope {
        schema_version: contract::CodeOccurrencesVersion::V1_0,
        repository: source.repository(),
        generation: source.generation(),
        truncated: false,
        next_cursor: rootlight_mcp_contract::vertical::RequiredNullable(None),
        completeness: rootlight_mcp_contract::completeness::ResultCompleteness::complete(),
        usage: rootlight_mcp_contract::vertical::UsageSummary {
            rows: 16,
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: rootlight_mcp_contract::vertical::CacheStatus::NotApplicable,
            trace_id: "occurrences-fixture".to_owned(),
        },
        data: contract::CodeOccurrencesData {
            source: source.clone(),
            occurrences,
            provenance: vec![contract::OccurrenceProducer {
                id: producer,
                repository: source.repository(),
                generation: source.generation(),
                producer_kind: "parser".to_owned(),
                producer_name: "fixture".to_owned(),
                producer_version: "1.0".to_owned(),
                configuration_hash: ContentHash::from_bytes([5; 32]),
                binary_digest: ContentHash::from_bytes([6; 32]),
                frontend_version: Some("native".to_owned()),
                language: "typescript".to_owned(),
                tier: rootlight_ir::AnalysisTier::TierB,
                build_context_digest: ContentHash::from_bytes([7; 32]),
                rule: Some("exact-field".to_owned()),
            }],
            read_usage: contract::SourceOccurrencesUsage {
                rows: 16,
                results: 3,
                source_bytes: 0,
                memory_upper_bytes: 8192,
                json_bytes: 4096,
                estimated_tokens: 4096,
                elapsed_micros: 10,
            },
            total_response_memory_bytes: 16384,
        },
        trust: rootlight_mcp_contract::TrustClassification::UntrustedRepositoryData,
    })
    .unwrap()
}

#[test]
fn current_contract_is_exact_and_does_not_revise_existing_tool_versions() {
    assert_eq!(VerticalTool::CodeOccurrences.contract_version(), "1.0");
    assert_eq!(VerticalTool::CodeLocate.contract_version(), "1.10");
    assert_eq!(VerticalTool::SymbolExplain.contract_version(), "1.9");
    assert_eq!(VerticalTool::SourceFind.contract_version(), "1.1");
    let contract = ToolContract::compile(VerticalTool::CodeOccurrences).unwrap();
    assert!(contract.input_validator.is_valid(&input()));
    assert!(
        contract
            .output_validator(ContractSelection::Current)
            .is_valid(&output())
    );
    let typed = decode_typed_input(VerticalTool::CodeOccurrences, &input()).unwrap();
    assert!(typed_output_is_valid(
        VerticalTool::CodeOccurrences,
        &typed,
        &output()
    ));
}

#[test]
fn source_roles_and_complete_candidate_proof_cannot_be_weakened_by_output_claims() {
    let typed = decode_typed_input(VerticalTool::CodeOccurrences, &input()).unwrap();
    for mutation in [
        "source_hash",
        "span",
        "owner_shape",
        "unknown_role",
        "duplicate_occurrence",
        "candidate_count",
        "candidate_duplicate",
        "producer_generation",
        "missing_producer",
        "partial",
        "truncated",
        "cursor",
    ] {
        let mut changed = output();
        match mutation {
            "source_hash" => {
                changed["data"]["occurrences"][0]["source"]["content_hash"] =
                    json!(ContentHash::from_bytes([90; 32]))
            }
            "span" => changed["data"]["occurrences"][0]["source"]["span"]["end_byte"] = json!(64),
            "owner_shape" => changed["data"]["occurrences"][0]["enclosing"] = json!("not-a-symbol"),
            "unknown_role" => changed["data"]["occurrences"][0]["role"] = json!("future_role"),
            "duplicate_occurrence" => {
                changed["data"]["occurrences"][1]["id"] =
                    changed["data"]["occurrences"][0]["id"].clone()
            }
            "candidate_count" => {
                changed["data"]["occurrences"][0]["target"]["total_count"] = json!(4)
            }
            "candidate_duplicate" => {
                changed["data"]["occurrences"][0]["target"]["symbols"][1] =
                    changed["data"]["occurrences"][0]["target"]["symbols"][0].clone()
            }
            "producer_generation" => {
                changed["data"]["provenance"][0]["generation"] =
                    json!(GenerationId::from_bytes([90; 20]))
            }
            "missing_producer" => changed["data"]["provenance"] = json!([]),
            "partial" => changed["completeness"]["state"] = json!("indeterminate"),
            "truncated" => changed["truncated"] = json!(true),
            _ => changed["next_cursor"] = json!("invented-cursor"),
        }
        assert!(
            !typed_output_is_valid(VerticalTool::CodeOccurrences, &typed, &changed),
            "{mutation}"
        );
    }
}

#[test]
fn bounded_target_uncertainty_remains_distinct_from_complete_occurrence_enumeration() {
    let typed = decode_typed_input(VerticalTool::CodeOccurrences, &input()).unwrap();
    let mut value = output();
    value["data"]["occurrences"][0]["target"]["total_count"] = json!(9);
    value["data"]["occurrences"][0]["target"]["completeness"] = json!("bounded");
    assert!(typed_output_is_valid(
        VerticalTool::CodeOccurrences,
        &typed,
        &value
    ));
    let contract::CodeOccurrencesOutput::Success(parsed) = serde_json::from_value(value).unwrap()
    else {
        panic!("success")
    };
    assert_eq!(
        parsed.completeness.state,
        rootlight_mcp_contract::completeness::CompletenessState::Complete
    );
}

#[test]
fn role_union_is_closed_and_preserves_empty_presence() {
    let mut empty = input();
    empty["roles"] = json!([]);
    let decoded: contract::CodeOccurrencesInput = serde_json::from_value(empty).unwrap();
    assert_eq!(decoded.roles, Some(Vec::new()));
    let mut unknown = input();
    unknown["roles"] = json!(["future_role"]);
    assert!(decode_typed_input(VerticalTool::CodeOccurrences, &unknown).is_err());
    let mut duplicate = input();
    duplicate["roles"] = json!(["reference", "reference"]);
    let typed = decode_typed_input(VerticalTool::CodeOccurrences, &duplicate).unwrap();
    assert!(!typed_input_invariants_are_valid(
        VerticalTool::CodeOccurrences,
        &typed,
        ExposureProfile::Developer
    ));
}
