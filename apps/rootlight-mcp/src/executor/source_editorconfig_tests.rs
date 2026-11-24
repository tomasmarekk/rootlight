//! Witness projection and complete-or-error public budgeting.

use std::collections::BTreeMap;

use super::*;
use rootlight_mcp_contract::source_editorconfig as contract;

fn proof(file: u8, bounds: std::ops::Range<u64>) -> client::SourceReference {
    client::SourceReference::new(
        repository(),
        generation(),
        FileId::from_bytes([file; 20]),
        bounds,
        ContentHash::from_bytes([file; 32]),
        None,
    )
    .unwrap()
}

fn witness(section: bool) -> client::EditorConfigWitness {
    client::EditorConfigWitness {
        directory: String::new(),
        section: section.then(|| proof(5, 0..8)),
        key: proof(5, 10..17),
        value: proof(5, 19..23),
    }
}
fn result() -> client::SourceEditorConfigResult {
    client::SourceEditorConfigResult {
        source: proof(4, 0..42),
        path: "src/Example.vue".to_owned(),
        outcome: client::SourceEditorConfigOutcome::Effective {
            settings: Box::new(client::EditorConfigSettings {
                properties: BTreeMap::from([(
                    "indent_size".to_owned(),
                    client::EditorConfigProperty {
                        value: client::EditorConfigValue::Columns(
                            std::num::NonZeroU32::new(2).unwrap(),
                        ),
                        evidence: witness(true),
                        derivation: Some(client::EditorConfigDerivation::IndentSizeFromTabWidth {
                            tab_request: Box::new(witness(true)),
                        }),
                    },
                )]),
                root: Some(witness(false)),
            }),
        },
    }
}

fn arguments(source: &client::SourceReference) -> Value {
    json!({"source": client_source_ref(source).unwrap()})
}

#[tokio::test]
async fn editorconfig_returns_complete_nested_witnesses_and_measured_output() {
    let response = result();
    let args = arguments(&response.source);
    let harness = Harness::new(FakeOutcome::SourceEditorConfig(Ok(response.clone())));
    let output = execute(
        &harness.executor,
        VerticalTool::SourceEditorConfig,
        args.clone(),
    )
    .await
    .unwrap();
    let output = Value::Object(output);
    let data = &output["data"];
    assert_eq!(output["trust"], "untrusted_repository_data");
    assert_eq!(data["outcome"]["status"], "effective");
    let settings = &data["outcome"]["settings"];
    assert_eq!(settings["root"]["section"], Value::Null);
    let property = &settings["properties"]["indent_size"];
    assert_eq!(property["value"], json!({"kind":"columns","value":2}));
    assert_eq!(property["evidence"]["key"]["span"]["start_byte"], 10);
    assert_eq!(
        property["derivation"]["tab_request"]["section"]["span"]["end_byte"],
        8
    );
    assert_eq!(
        output["usage"]["json_bytes"],
        serde_json::to_vec(&output).unwrap().len()
    );
    assert_eq!(output["usage"]["rows"], 0);
    let contract::SourceEditorConfigOutput::Success(output) =
        serde_json::from_value(output).unwrap()
    else {
        panic!("the response is complete");
    };
    assert!(output.is_valid_for(&serde_json::from_value(args).unwrap()));
    let ObservedCall::SourceEditorConfig(call) = harness.only_call() else {
        panic!("the ordinary typed port must be used");
    };
    assert_eq!(call.request, response.source);
    assert!(call.options.effective_budget().is_some());
}

#[tokio::test]
async fn editorconfig_refuses_partial_source_final_budget_and_cross_generation_witness() {
    let response = result();
    let harness = Harness::new(FakeOutcome::SourceEditorConfig(Ok(response.clone())));
    assert!(
        execute(
            &harness.executor,
            VerticalTool::SourceEditorConfig,
            arguments(&proof(4, 1..42)),
        )
        .await
        .is_err()
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
    let mut short = arguments(&response.source);
    short["budget"] = json!({"max_tokens": 100});
    let budget_error = execute(&harness.executor, VerticalTool::SourceEditorConfig, short)
        .await
        .expect_err("an intact response exceeds the admitted token budget");
    assert_eq!(
        budget_error.public_error().unwrap().code(),
        ErrorCode::BudgetExceeded,
    );

    let mut forged = response;
    forged.outcome = client::SourceEditorConfigOutcome::Unknown {
        reason: client::SourceEditorConfigUnknown::Evaluation(
            client::EditorConfigUnknown::Unsupported {
                directory: String::new(),
                reason: client::EditorConfigParseFailure::Glob,
                source: Box::new(
                    client::SourceReference::new(
                        repository(),
                        GenerationId::from_bytes([3; 20]),
                        FileId::from_bytes([5; 20]),
                        0..16,
                        ContentHash::from_bytes([5; 32]),
                        None,
                    )
                    .unwrap(),
                ),
            },
        ),
    };
    let args = arguments(&forged.source);
    let harness = Harness::new(FakeOutcome::SourceEditorConfig(Ok(forged)));
    assert!(
        execute(&harness.executor, VerticalTool::SourceEditorConfig, args)
            .await
            .is_err()
    );
}
