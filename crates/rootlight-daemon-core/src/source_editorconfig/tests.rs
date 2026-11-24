//! Wire admission and correlation controls for one retained settings result.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use super::*;
use crate::{
    ClientInstanceId, ControlService, DEFAULT_REQUEST_TIMEOUT, FirstSliceIpcContext,
    FirstSliceIpcFuture, FirstSliceIpcHandler, common, dispatch_first_slice,
    first_slice_request_from_wire,
};
use daemon::source_editor_config_response::Outcome;
use rootlight_operations::{Cancellation, OperationJournal};
use rootlight_protocol::SOURCE_EDITORCONFIG_CAPABILITY;

const MINOR: u32 = SOURCE_EDITORCONFIG_PROTOCOL_MINOR;

fn source(file: u8, start: u64, end: u64) -> FirstSliceSourceRef {
    FirstSliceSourceRef {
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

fn witness(section: bool) -> SourceEditorConfigWitness {
    SourceEditorConfigWitness {
        directory: "nested".to_owned(),
        section: section.then(|| source(4, 0, 3)),
        key: Some(source(4, 4, 15)),
        value: Some(source(4, 17, 18)),
    }
}

fn fixture() -> (SourceEditorConfigRequest, SourceEditorConfigResponse) {
    let source = Some(source(3, 0, 0));
    let schema_version = Some(common::ContractVersion { major: 1, minor: 0 });
    (
        SourceEditorConfigRequest {
            schema_version,
            source: source.clone(),
        },
        SourceEditorConfigResponse {
            schema_version,
            source,
            path: "nested/empty.ts".to_owned(),
            outcome: Some(Outcome::Effective(Box::new(SourceEditorConfigSettings {
                root: Some(witness(false)),
                properties: vec![daemon::SourceEditorConfigProperty {
                    name: "tab_width".to_owned(),
                    value: Some(SourceEditorConfigValue {
                        kind: Some(source_editor_config_value::Kind::Columns(2)),
                    }),
                    evidence: Some(witness(true)),
                    derivation: Some(SourceEditorConfigDerivation {
                        kind: Some(
                            source_editor_config_derivation::Kind::TabWidthFromIndentSize(
                                daemon::SourceEditorConfigMarker {},
                            ),
                        ),
                    }),
                }],
            }))),
        },
    )
}

fn effective(response: &mut SourceEditorConfigResponse) -> &mut SourceEditorConfigSettings {
    match response.outcome.as_mut() {
        Some(Outcome::Effective(settings)) => settings,
        _ => panic!("expected effective settings fixture"),
    }
}

#[test]
fn negotiated_capability_appears_only_for_the_new_minor() {
    let nonce = [7; 16];
    let service = ControlService::new(Arc::new(OperationJournal::open_in_memory().unwrap()), nonce);
    for (minor, expected) in [(MINOR - 1, false), (MINOR, true)] {
        let version = Some(common::ContractVersion { major: 1, minor });
        let hello = service.negotiate(&daemon::ClientHello {
            supported_protocols: Some(common::VersionRange {
                minimum: version,
                maximum: version,
            }),
            capabilities: Vec::new(),
            expected_instance_nonce: nonce.to_vec(),
            client_instance_id: vec![9; 16],
        });
        assert_eq!(hello.selected_protocol, version);
        assert!(hello.error.is_none());
        assert_eq!(
            hello
                .capabilities
                .iter()
                .any(|capability| capability == SOURCE_EDITORCONFIG_CAPABILITY),
            expected
        );
    }
}

#[test]
fn requires_whole_file_geometry_and_preserves_advisory_line_hints() {
    let (mut request, mut response) = fixture();
    assert!(validate_request(&request).is_ok());
    assert!(correlates(&request, &response, MINOR));
    let mut contract = request.source.clone().unwrap();
    contract.start_line = Some(1);
    contract.end_line = Some(1);
    request.source = Some(contract.clone());
    assert!(correlates(&request, &response, MINOR));
    response.source.as_mut().unwrap().end_byte = 1;
    assert!(!correlates(&request, &response, MINOR));

    contract.start_byte = 1;
    contract.end_byte = 2;
    request.source = Some(contract);
    assert!(validate_request(&request).is_err());
    let wire = Some(daemon::request_envelope::Request::SourceEditorConfig(
        request,
    ));
    assert!(matches!(
        first_slice_request_from_wire(wire),
        Ok(Some(FirstSliceIpcRequest::SourceEditorConfig(_)))
    ));
}

#[test]
fn returns_distinct_empty_effective_and_typed_unknown_states() {
    let (request, mut response) = fixture();
    effective(&mut response).properties.clear();
    assert!(correlates(&request, &response, MINOR));

    response.outcome = Some(Outcome::Unknown(SourceEditorConfigUnknown {
        reason: Some(source_editor_config_unknown::Reason::UnobservedAncestry(
            daemon::SourceEditorConfigMarker {},
        )),
    }));
    assert!(correlates(&request, &response, MINOR));
    let unsupported = |reason, evidence| {
        Outcome::Unknown(SourceEditorConfigUnknown {
            reason: Some(source_editor_config_unknown::Reason::Evaluation(
                daemon::SourceEditorConfigEvaluationUnknown {
                    kind: Some(source_editor_config_evaluation_unknown::Kind::Unsupported(
                        daemon::SourceEditorConfigUnsupported {
                            directory: "nested".to_owned(),
                            reason,
                            source: Some(evidence),
                        },
                    )),
                },
            )),
        })
    };
    response.outcome = Some(unsupported(3, source(4, 0, 3)));
    assert!(correlates(&request, &response, MINOR));
    response.outcome = Some(unsupported(0, source(4, 0, 3)));
    assert!(!correlates(&request, &response, MINOR));
    let mut foreign = source(4, 0, 3);
    foreign.generation = Some(common::GenerationId {
        value: vec![91; 20],
    });
    response.outcome = Some(unsupported(3, foreign));
    assert!(!correlates(&request, &response, MINOR));
}

#[test]
fn rejects_forged_witnesses_and_property_order_before_returning() {
    let (request, original) = fixture();
    let mut response = original.clone();
    effective(&mut response).properties[0]
        .evidence
        .as_mut()
        .unwrap()
        .value = Some(source(5, 17, 18));
    assert!(!correlates(&request, &response, MINOR));

    let mut response = original.clone();
    effective(&mut response).properties[0]
        .evidence
        .as_mut()
        .unwrap()
        .key
        .as_mut()
        .unwrap()
        .repository = Some(common::RepositoryId { value: vec![7; 16] });
    assert!(!correlates(&request, &response, MINOR));

    let mut response = original.clone();
    let settings = effective(&mut response);
    settings.properties.push(settings.properties[0].clone());
    assert!(!correlates(&request, &response, MINOR));

    let mut response = original.clone();
    let root = effective(&mut response).root.as_mut().unwrap();
    root.value = Some(source(4, 17, 17));
    assert!(!correlates(&request, &response, MINOR));

    let mut response = original;
    let property = &mut effective(&mut response).properties[0];
    let mut tab_request = witness(true);
    tab_request.key.as_mut().unwrap().generation =
        Some(common::GenerationId { value: vec![7; 20] });
    property.derivation = Some(SourceEditorConfigDerivation {
        kind: Some(
            source_editor_config_derivation::Kind::IndentSizeFromTabWidth(Box::new(
                daemon::SourceEditorConfigIndentSizeFromTabWidth {
                    tab_request: Some(tab_request),
                },
            )),
        ),
    });
    assert!(!correlates(&request, &response, MINOR));
}

struct RecordingHandler {
    response: SourceEditorConfigResponse,
    calls: AtomicUsize,
}

impl FirstSliceIpcHandler for RecordingHandler {
    fn dispatch(
        &self,
        request: FirstSliceIpcRequest,
        _context: FirstSliceIpcContext,
    ) -> FirstSliceIpcFuture {
        assert!(matches!(
            request,
            FirstSliceIpcRequest::SourceEditorConfig(_)
        ));
        self.calls.fetch_add(1, Ordering::Relaxed);
        let response = self.response.clone();
        Box::pin(async move { Ok(FirstSliceIpcResponse::SourceEditorConfig(response)) })
    }
}

fn context(minor: u32, budget: Option<FirstSliceEffectiveBudget>) -> FirstSliceIpcContext {
    FirstSliceIpcContext {
        client_instance_id: ClientInstanceId::SYSTEM,
        selected_protocol_minor: minor,
        cancellation: Cancellation::new(),
        deadline: Some(Instant::now() + DEFAULT_REQUEST_TIMEOUT),
        effective_budget: budget,
        index_admission: None,
    }
}

#[tokio::test]
async fn dispatch_gates_minor_before_handler_and_rejects_over_budget_properties() {
    let (request, response) = fixture();
    let handler = RecordingHandler {
        response: response.clone(),
        calls: AtomicUsize::new(0),
    };
    let request = FirstSliceIpcRequest::SourceEditorConfig(request);
    let legacy = dispatch_first_slice(&handler, request.clone(), context(MINOR - 1, None)).await;
    assert!(
        matches!(legacy, daemon::response_envelope::Response::Error(error)
                     if error.code == common::ErrorCode::ProtocolMismatch as i32)
    );
    assert_eq!(handler.calls.load(Ordering::Relaxed), 0);
    let current = dispatch_first_slice(&handler, request.clone(), context(MINOR, None)).await;
    assert_eq!(
        current,
        daemon::response_envelope::Response::SourceEditorConfig(response)
    );
    assert_eq!(handler.calls.load(Ordering::Relaxed), 1);

    let budget = FirstSliceEffectiveBudget {
        rows: 3,
        edges: 1,
        results: 1,
        source_bytes: 20,
        json_bytes: 5000,
        estimated_tokens: 5000,
        memory_bytes: 5000,
        duration: Duration::from_secs(1),
        depth: None,
        paths: None,
        source_verification_duration_explicit: true,
    };
    let mut response = handler.response;
    let settings = effective(&mut response);
    let mut property = settings.properties[0].clone();
    property.name = "trim_trailing_whitespace".to_owned();
    settings.properties.push(property);
    let handler = RecordingHandler {
        response,
        calls: AtomicUsize::new(0),
    };
    let oversized = dispatch_first_slice(&handler, request, context(MINOR, Some(budget))).await;
    assert_eq!(handler.calls.load(Ordering::Relaxed), 1);
    assert!(
        matches!(oversized, daemon::response_envelope::Response::Error(error)
                     if error.code == common::ErrorCode::Internal as i32)
    );
}
