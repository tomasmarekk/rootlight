//! Contract checks at public tool admission.

use super::*;
use rootlight_ids::{ContentHash, FileId, GenerationId, RepositoryId};
use rootlight_ir::{SourceRef, SourceSpan};
use rootlight_mcp_contract::{
    TrustClassification,
    completeness::ResultCompleteness,
    source_editorconfig as contract,
    vertical::{CacheStatus, RequiredNullable, UsageSummary},
};

fn source() -> SourceRef {
    SourceRef::new(
        RepositoryId::from_bytes([1; 16]),
        GenerationId::from_bytes([2; 20]),
        SourceSpan::new(FileId::from_bytes([3; 20]), 0, 25).unwrap(),
        ContentHash::from_bytes([4; 32]),
        None,
    )
}

pub(super) fn input() -> Value {
    json!({"source": source()})
}

pub(super) fn output() -> Value {
    let source = source();
    serde_json::to_value(contract::SourceEditorConfigEnvelope {
        schema_version: contract::SourceEditorConfigVersion::V1_0,
        repository: source.repository(),
        generation: source.generation(),
        truncated: false,
        next_cursor: RequiredNullable(None),
        completeness: ResultCompleteness::complete(),
        usage: UsageSummary {
            rows: 0,
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: CacheStatus::NotApplicable,
            trace_id: "editorconfig-fixture".to_owned(),
        },
        data: contract::SourceEditorConfigData {
            source,
            path: "src/Example.vue".to_owned(),
            outcome: contract::SourceEditorConfigOutcome::Unknown {
                reason: contract::SourceEditorConfigUnknown::UnobservedAncestry,
            },
        },
        trust: TrustClassification::UntrustedRepositoryData,
    })
    .unwrap()
}

#[test]
fn editorconfig_advertises_exact_generation_complete_contract_and_checks_geometry() {
    let tool = VerticalTool::SourceEditorConfig;
    assert_eq!(tool.name(), "source.editorconfig");
    assert_eq!(tool.contract_version(), "1.0");
    let contract = ToolContract::compile(tool).unwrap();
    let mut arguments = input();
    assert!(contract.input_validator.is_valid(&arguments));
    let typed = decode_typed_input(tool, &arguments).unwrap();
    let mut reply = output();
    assert!(contract.output_validator.is_valid(&reply));
    assert!(typed_output_is_valid(tool, &typed, &reply));
    reply["data"]["source"]["span"]["end_byte"] = json!(24);
    assert!(!typed_output_is_valid(tool, &typed, &reply));
    arguments["source"]["span"]["start_byte"] = json!(1);
    assert!(!contract.input_validator.is_valid(&arguments));
    assert!(decode_typed_input(tool, &arguments).is_err());
}
