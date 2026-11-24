//! Generation, whole-file admission, and evaluator wire-shape controls.

use rootlight_ids::{ContentHash, FileId};
use rootlight_ir::{LineRange, SourceSpan};
use schemars::schema_for;
use serde_json::{Value, json};

use super::*;
use crate::vertical::CacheStatus;

fn reference(file: u8, start: u64, end: u64) -> SourceRef {
    SourceRef::new(
        RepositoryId::from_bytes([1; 16]),
        GenerationId::from_bytes([2; 20]),
        SourceSpan::new(FileId::from_bytes([file; 20]), start, end).unwrap(),
        ContentHash::from_bytes([file; 32]),
        None,
    )
}

fn input() -> SourceEditorConfigInput {
    SourceEditorConfigInput {
        source: reference(3, 0, 0),
        budget: None,
    }
}

fn witness() -> EditorConfigWitness {
    EditorConfigWitness {
        directory: "nested".to_owned(),
        section: RequiredNullable(Some(reference(4, 0, 3))),
        key: reference(4, 4, 15),
        value: reference(4, 17, 18),
    }
}

fn effective() -> SourceEditorConfigOutcome {
    SourceEditorConfigOutcome::Effective {
        settings: Box::new(EditorConfigSettings {
            properties: BTreeMap::from([(
                "tab_width".to_owned(),
                EditorConfigProperty {
                    value: EditorConfigValue::Columns(NonZeroU32::new(2).unwrap()),
                    evidence: witness(),
                    derivation: RequiredNullable(Some(
                        EditorConfigDerivation::TabWidthFromIndentSize,
                    )),
                },
            )]),
            root: RequiredNullable(None),
        }),
    }
}

fn envelope(outcome: SourceEditorConfigOutcome) -> SourceEditorConfigEnvelope {
    let source = input().source;
    SourceEditorConfigEnvelope {
        schema_version: SourceEditorConfigVersion::V1_0,
        repository: source.repository(),
        generation: source.generation(),
        truncated: false,
        next_cursor: RequiredNullable(None),
        completeness: ResultCompleteness {
            state: CompletenessState::Complete,
            limiting_resources: Vec::new(),
            continuation: ContinuationAvailability::NotApplicable,
            guidance: Vec::new(),
        },
        usage: UsageSummary {
            rows: 2,
            edges: 0,
            source_bytes: 18,
            json_bytes: 500,
            estimated_tokens: 200,
            wall_time_ms: 1,
            cache_status: CacheStatus::NotApplicable,
            trace_id: "editorconfig-proof".to_owned(),
        },
        data: SourceEditorConfigData {
            source,
            path: "nested/empty.ts".to_owned(),
            outcome,
        },
        trust: TrustClassification::UntrustedRepositoryData,
    }
}

fn unknown(reason: SourceEditorConfigUnknown) -> SourceEditorConfigOutcome {
    SourceEditorConfigOutcome::Unknown { reason }
}

#[test]
fn whole_file_schema_and_decoder_admit_empty_sources_and_refuse_start_offsets() {
    let schema = serde_json::to_value(schema_for!(SourceEditorConfigInput)).unwrap();
    let schema = jsonschema::draft202012::new(&schema).unwrap();
    let valid = serde_json::to_value(input()).unwrap();
    assert!(schema.is_valid(&valid));
    assert_eq!(
        serde_json::from_value::<SourceEditorConfigInput>(valid.clone()).unwrap(),
        input()
    );

    let mut partial = valid.clone();
    partial["source"]["span"]["start_byte"] = json!(1);
    partial["source"]["span"]["end_byte"] = json!(2);
    assert!(!schema.is_valid(&partial));
    assert!(serde_json::from_value::<SourceEditorConfigInput>(partial).is_err());
    assert!(
        !SourceEditorConfigInput {
            source: reference(3, 1, 2),
            budget: None
        }
        .is_valid()
    );

    let mut active = valid;
    active["source"]["generation"] = json!("active");
    assert!(!schema.is_valid(&active));
    assert!(serde_json::from_value::<SourceEditorConfigInput>(active).is_err());
}

#[test]
fn evaluator_outcomes_keep_exact_tags_and_distinguish_empty_from_unknown() {
    let schema = serde_json::to_value(schema_for!(SourceEditorConfigOutput)).unwrap();
    let schema = jsonschema::draft202012::new(&schema).unwrap();
    let cases = [
        (envelope(effective()), "effective"),
        (
            envelope(unknown(SourceEditorConfigUnknown::UnobservedAncestry)),
            "unknown",
        ),
        (
            envelope(unknown(SourceEditorConfigUnknown::Evaluation(
                EditorConfigUnknown::Unavailable {
                    directory: "nested".to_owned(),
                    reason: EditorConfigUnavailable::Unobserved,
                },
            ))),
            "unknown",
        ),
        (
            envelope(unknown(SourceEditorConfigUnknown::Evaluation(
                EditorConfigUnknown::Unsupported {
                    directory: "nested".to_owned(),
                    reason: EditorConfigParseFailure::Glob,
                    source: reference(4, 0, 3),
                },
            ))),
            "unknown",
        ),
        (
            envelope(SourceEditorConfigOutcome::Effective {
                settings: Box::new(EditorConfigSettings {
                    properties: BTreeMap::new(),
                    root: RequiredNullable(None),
                }),
            }),
            "effective",
        ),
    ];
    for (case, status) in &cases {
        assert!(case.is_valid_for(&input()));
        let encoded =
            serde_json::to_value(SourceEditorConfigOutput::Success(case.clone())).unwrap();
        assert!(schema.is_valid(&encoded), "{encoded}");
        assert_eq!(encoded["data"]["outcome"]["status"], json!(status));
        assert_eq!(
            serde_json::from_value::<SourceEditorConfigOutput>(encoded).unwrap(),
            SourceEditorConfigOutput::Success(case.clone())
        );
    }
    let settings = serde_json::to_value(&cases[0].0.data.outcome).unwrap()["settings"].clone();
    assert_eq!(
        settings["properties"]["tab_width"]["value"],
        json!({"kind":"columns","value":2})
    );
    assert_eq!(
        settings["properties"]["tab_width"]["derivation"],
        json!({"kind":"tab_width_from_indent_size"})
    );
    assert_eq!(settings["root"], Value::Null);
    assert_eq!(
        serde_json::to_value(&cases[1].0.data.outcome).unwrap()["reason"],
        json!({"kind":"unobserved_ancestry"})
    );
    assert_eq!(
        serde_json::to_value(&cases[2].0.data.outcome).unwrap()["reason"],
        json!({
            "kind":"evaluation","details":{"kind":"unavailable","directory":"nested","reason":"unobserved"}
        })
    );
    assert_eq!(
        serde_json::to_value(EditorConfigValue::Choice(EditorConfigChoice::Utf8Bom)).unwrap(),
        json!({"kind":"choice", "value":"utf-8-bom"})
    );
    assert_eq!(
        serde_json::to_value(EditorConfigValue::Unset).unwrap(),
        json!({"kind":"unset"})
    );
    let mut ambiguous = serde_json::to_value(&cases[1].0).unwrap();
    ambiguous["data"]["outcome"]["settings"] = json!({"properties":{},"root":null});
    assert!(!schema.is_valid(&ambiguous));
    assert!(serde_json::from_value::<SourceEditorConfigOutput>(ambiguous).is_err());
}

#[test]
fn witness_correlation_keeps_cross_file_sources_and_refuses_foreign_or_mixed_evidence() {
    let original = envelope(effective());
    let mut caller = input();
    caller.source = SourceRef::new(
        caller.source.repository(),
        caller.source.generation(),
        caller.source.span(),
        caller.source.content_hash(),
        Some(LineRange::new(1, 1).unwrap()),
    );
    assert!(original.is_valid_for(&caller));
    let mut forged_target = original.clone();
    forged_target.data.source = reference(4, 0, 0);
    assert!(!forged_target.is_valid_for(&caller));

    let mut forged = original;
    let SourceEditorConfigOutcome::Effective { settings } = &mut forged.data.outcome else {
        unreachable!();
    };
    let property = settings.properties.get_mut("tab_width").unwrap();
    property.evidence.value = reference(5, 17, 18);
    assert!(!forged.is_valid_for(&caller));

    let unsupported = envelope(unknown(SourceEditorConfigUnknown::Evaluation(
        EditorConfigUnknown::Unsupported {
            directory: "nested".to_owned(),
            reason: EditorConfigParseFailure::Line,
            source: SourceRef::new(
                RepositoryId::from_bytes([8; 16]),
                caller.source.generation(),
                reference(4, 0, 3).span(),
                reference(4, 0, 3).content_hash(),
                None,
            ),
        },
    )));
    assert!(!unsupported.is_valid_for(&caller));
}
