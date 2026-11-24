//! Verify the additive EditorConfig contract and preserved cross-file source geometry.

use prost::Message;
use prost_types::FileDescriptorSet;

use crate::{
    CURRENT_PROTOCOL_MINOR, FILE_DESCRIPTOR_SET, PROTOCOL_VERSION, SOURCE_EDITORCONFIG_CAPABILITY,
    SOURCE_EDITORCONFIG_PROTOCOL_MINOR,
    generated::{common::v1 as common, daemon::v1 as daemon},
};

fn source(file: u8, start: u64, end: u64) -> daemon::FirstSliceSourceRef {
    daemon::FirstSliceSourceRef {
        repository: Some(common::RepositoryId { value: vec![1; 16] }),
        generation: Some(common::GenerationId { value: vec![2; 20] }),
        file: Some(common::FileId {
            value: vec![file; 20],
        }),
        start_byte: start,
        end_byte: end,
        content_hash: Some(common::ContentHash {
            value: vec![file; 32],
        }),
        start_line: None,
        end_line: None,
    }
}

fn schema() -> common::ContractVersion {
    common::ContractVersion { major: 1, minor: 0 }
}

fn wire_round_trip<T: Message + Default + PartialEq + std::fmt::Debug>(message: &T) -> Vec<u8> {
    let wire = message.encode_to_vec();
    assert_eq!(&T::decode(wire.as_slice()).unwrap(), message);
    wire
}

#[test]
fn envelope_editorconfig_tag_is_additive_to_the_frozen_baseline() {
    let request = daemon::RequestEnvelope {
        request: Some(daemon::request_envelope::Request::SourceEditorConfig(
            daemon::SourceEditorConfigRequest::default(),
        )),
        ..Default::default()
    };
    let response = daemon::ResponseEnvelope {
        response: Some(daemon::response_envelope::Response::SourceEditorConfig(
            daemon::SourceEditorConfigResponse::default(),
        )),
        ..Default::default()
    };
    assert_eq!(wire_round_trip(&request), [0xba, 0x03, 0]);
    assert_eq!(wire_round_trip(&response), [0xba, 0x03, 0]);

    let frozen = FileDescriptorSet::decode(
        include_bytes!("../../../tests/fixtures/compatibility/protobuf/1.32/rootlight.desc")
            .as_slice(),
    )
    .unwrap();
    let current = FileDescriptorSet::decode(FILE_DESCRIPTOR_SET).unwrap();
    for envelope in ["RequestEnvelope", "ResponseEnvelope"] {
        for (descriptor, expected) in [(&frozen, None), (&current, Some(55))] {
            let message = descriptor
                .file
                .iter()
                .find(|file| file.name.as_deref() == Some("daemon_v1.proto"))
                .and_then(|file| {
                    file.message_type
                        .iter()
                        .find(|message| message.name() == envelope)
                })
                .unwrap();
            assert_eq!(
                message
                    .field
                    .iter()
                    .find(|field| field.name() == "source_editor_config")
                    .map(|field| field.number()),
                expected
            );
            assert_eq!(
                message
                    .field
                    .iter()
                    .find(|field| field.name() == "code_occurrences")
                    .map(|field| field.number()),
                Some(54)
            );
        }
    }
    assert_eq!(SOURCE_EDITORCONFIG_CAPABILITY, "source.editorconfig.v1");
    assert_eq!(SOURCE_EDITORCONFIG_PROTOCOL_MINOR, 33);
    assert_eq!(CURRENT_PROTOCOL_MINOR, 33);
    assert_eq!(PROTOCOL_VERSION, "1.33");
}

#[test]
fn exact_empty_target_retains_cross_file_witnesses_and_present_false() {
    use daemon::{
        source_editor_config_derivation::Kind as Derivation,
        source_editor_config_response::Outcome, source_editor_config_value::Kind as Value,
    };

    let target = source(7, 0, 0);
    let request = daemon::SourceEditorConfigRequest {
        schema_version: Some(schema()),
        source: Some(target.clone()),
    };
    wire_round_trip(&request);
    let root = daemon::SourceEditorConfigWitness {
        directory: String::new(),
        section: None,
        key: Some(source(8, 30, 34)),
        value: Some(source(8, 37, 41)),
    };
    let tab_request = daemon::SourceEditorConfigWitness {
        directory: String::new(),
        section: Some(source(8, 45, 48)),
        key: Some(source(8, 89, 100)),
        value: Some(source(8, 103, 106)),
    };
    let picked_width = daemon::SourceEditorConfigWitness {
        directory: "src".into(),
        section: Some(source(9, 0, 4)),
        key: Some(source(9, 5, 14)),
        value: Some(source(9, 15, 16)),
    };
    let response = daemon::SourceEditorConfigResponse {
        schema_version: Some(schema()),
        source: Some(target),
        path: "src/empty.md".to_string(),
        outcome: Some(Outcome::Effective(Box::new(
            daemon::SourceEditorConfigSettings {
                root: Some(root),
                properties: vec![
                    daemon::SourceEditorConfigProperty {
                        name: "indent_size".to_string(),
                        value: Some(daemon::SourceEditorConfigValue {
                            kind: Some(Value::Columns(4)),
                        }),
                        evidence: Some(picked_width),
                        derivation: Some(daemon::SourceEditorConfigDerivation {
                            kind: Some(Derivation::IndentSizeFromTabWidth(Box::new(
                                daemon::SourceEditorConfigIndentSizeFromTabWidth {
                                    tab_request: Some(tab_request),
                                },
                            ))),
                        }),
                    },
                    daemon::SourceEditorConfigProperty {
                        name: "insert_final_newline".to_string(),
                        value: Some(daemon::SourceEditorConfigValue {
                            kind: Some(Value::Boolean(false)),
                        }),
                        evidence: Some(daemon::SourceEditorConfigWitness {
                            directory: String::new(),
                            section: Some(source(8, 188, 194)),
                            key: Some(source(8, 196, 216)),
                            value: Some(source(8, 219, 224)),
                        }),
                        derivation: None,
                    },
                ],
            },
        ))),
    };
    wire_round_trip(&response);

    let empty = daemon::SourceEditorConfigValue {
        kind: Some(Value::Text(String::new())),
    };
    let unset = daemon::SourceEditorConfigValue {
        kind: Some(Value::Unset(daemon::SourceEditorConfigMarker {})),
    };
    assert_ne!(wire_round_trip(&empty), wire_round_trip(&unset));
    assert!(
        !wire_round_trip(&daemon::SourceEditorConfigValue {
            kind: Some(Value::Boolean(false))
        })
        .is_empty()
    );
    assert!(wire_round_trip(&daemon::SourceEditorConfigValue::default()).is_empty());
}

#[test]
fn unavailable_and_unsupported_are_distinct_from_an_empty_effective_result() {
    use daemon::{
        source_editor_config_evaluation_unknown::Kind, source_editor_config_response::Outcome,
        source_editor_config_unknown::Reason,
    };

    let mut response = daemon::SourceEditorConfigResponse {
        schema_version: Some(schema()),
        source: Some(source(7, 0, 11)),
        path: "src/file.ts".to_string(),
        outcome: Some(Outcome::Effective(Box::default())),
    };
    let empty = wire_round_trip(&response);
    let mut unknown = Vec::new();
    for reason in [
        Reason::UnobservedAncestry(daemon::SourceEditorConfigMarker {}),
        Reason::Evaluation(daemon::SourceEditorConfigEvaluationUnknown {
            kind: Some(Kind::Unavailable(daemon::SourceEditorConfigUnavailable {
                directory: "src".to_string(),
                reason: daemon::SourceEditorConfigUnavailableReason::Unreadable as i32,
            })),
        }),
        Reason::Evaluation(daemon::SourceEditorConfigEvaluationUnknown {
            kind: Some(Kind::Unsupported(daemon::SourceEditorConfigUnsupported {
                directory: String::new(),
                reason: daemon::SourceEditorConfigParseFailure::Glob as i32,
                source: Some(source(8, 10, 18)),
            })),
        }),
    ] {
        response.outcome = Some(Outcome::Unknown(daemon::SourceEditorConfigUnknown {
            reason: Some(reason),
        }));
        let new = wire_round_trip(&response);
        assert_ne!(new, empty);
        assert!(!unknown.contains(&new));
        unknown.push(new);
    }
}
