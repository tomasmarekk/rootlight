//! Real transport and response admission tests for typed settings.

use rootlight_ipc::AsyncLocalListener;

use super::*;
use crate::tests::{
    async_test_endpoint, serve_async_responses, test_source, valid_effective_budget_limits,
};
use daemon::source_editor_config_evaluation_unknown::Kind as Evaluation;
use daemon::source_editor_config_response::Outcome;
use daemon::source_editor_config_unknown::Reason;
use daemon::source_editor_config_value::Kind as Value;

fn wire_source(file: u8, start: u64, end: u64) -> Option<daemon::FirstSliceSourceRef> {
    let mut source = test_source(file, start, end);
    source.start_line = None;
    source.end_line = None;
    Some(source_reference_to_wire(&source))
}

fn witness(section: bool) -> daemon::SourceEditorConfigWitness {
    daemon::SourceEditorConfigWitness {
        directory: String::new(),
        section: section.then(|| wire_source(5, 8, 12).unwrap()),
        key: wire_source(5, 13, 20),
        value: wire_source(5, 22, 26),
    }
}

fn wire_property(name: &str, kind: Value) -> daemon::SourceEditorConfigProperty {
    daemon::SourceEditorConfigProperty {
        name: name.to_owned(),
        value: Some(daemon::SourceEditorConfigValue { kind: Some(kind) }),
        evidence: Some(witness(true)),
        derivation: None,
    }
}

fn fixture() -> (SourceReference, daemon::SourceEditorConfigResponse) {
    let mut source = test_source(4, 0, 35);
    source.start_line = Some(1);
    source.end_line = Some(4);
    (
        source,
        daemon::SourceEditorConfigResponse {
            schema_version: Some(first_slice_schema()),
            source: wire_source(4, 0, 35),
            path: "src/Example.vue".to_owned(),
            outcome: Some(Outcome::Effective(Box::new(daemon::SourceEditorConfigSettings {
                properties: vec![
                    wire_property("charset", Value::Choice(daemon::SourceEditorConfigChoice::Utf8Bom as i32)),
                    daemon::SourceEditorConfigProperty {
                        derivation: Some(daemon::SourceEditorConfigDerivation {
                            kind: Some(daemon::source_editor_config_derivation::Kind::IndentSizeFromTabWidth(
                                Box::new(daemon::SourceEditorConfigIndentSizeFromTabWidth {
                                    tab_request: Some(witness(true)),
                                }),
                            )),
                        }),
                        ..wire_property("indent_size", Value::Columns(2))
                    },
                ],
                root: Some(witness(false)),
            }))),
        },
    )
}

fn effective(
    response: &mut daemon::SourceEditorConfigResponse,
) -> &mut daemon::SourceEditorConfigSettings {
    match response.outcome.as_mut() {
        Some(Outcome::Effective(settings)) => settings,
        _ => panic!("expected effective fixture"),
    }
}

fn envelope(response: daemon::SourceEditorConfigResponse) -> daemon::response_envelope::Response {
    daemon::response_envelope::Response::SourceEditorConfig(response)
}

fn parse(
    source: &SourceReference,
    response: daemon::SourceEditorConfigResponse,
) -> Result<SourceEditorConfigResult, ClientError> {
    parse_response(
        envelope(response),
        source,
        RequestOptions::new(),
        SOURCE_EDITORCONFIG_PROTOCOL_MINOR,
    )
}

#[tokio::test]
async fn sync_and_async_methods_exchange_the_same_typed_request() {
    let (source, response) = fixture();
    let (_sync_temporary, endpoint) = async_test_endpoint("editorconfig-sync");
    let listener = AsyncLocalListener::bind(endpoint.clone()).unwrap();
    let nonce = [21; 16];
    let sync_client = Client::new(endpoint, nonce, [22; 16]);
    let sync_server = tokio::spawn(serve_async_responses(
        listener,
        nonce,
        vec![envelope(response.clone())],
    ));
    let sync_result = tokio::task::spawn_blocking({
        let source = source.clone();
        move || sync_client.source_editorconfig(&source)
    })
    .await
    .unwrap();
    let sync_requests = sync_server.await.unwrap();

    // The async fixture listens only when its client is ready to connect.
    let (_async_temporary, endpoint) = async_test_endpoint("editorconfig-async");
    let listener = AsyncLocalListener::bind(endpoint.clone()).unwrap();
    let client = Client::new(endpoint, nonce, [22; 16]);
    let async_server = tokio::spawn(serve_async_responses(
        listener,
        nonce,
        vec![envelope(response)],
    ));
    let options = RequestOptions::new()
        .with_effective_budget(EffectiveBudget::new(valid_effective_budget_limits()).unwrap());
    let async_result = client
        .source_editorconfig_async_with_options(&source, options)
        .await
        .unwrap();
    assert_eq!(sync_result.unwrap(), async_result);
    assert_eq!(async_result.source.start_line, None);
    let json = serde_json::to_value(async_result).unwrap();
    assert_eq!(json["outcome"]["status"], "effective");
    assert_eq!(
        json["outcome"]["settings"]["properties"]["charset"]["value"],
        serde_json::json!({"kind": "choice", "value": "utf-8-bom"}),
    );
    assert_eq!(
        json["outcome"]["settings"]["properties"]["indent_size"]["derivation"]["kind"],
        "indent_size_from_tab_width",
    );
    assert!(json["outcome"]["settings"]["root"]["section"].is_null());

    let async_requests = async_server.await.unwrap();
    let [sync_request] = sync_requests.as_slice() else {
        panic!("one synchronous settings request expected");
    };
    let [async_request] = async_requests.as_slice() else {
        panic!("one asynchronous settings request expected");
    };
    let expected = Some(build_request(&source).unwrap());
    assert_eq!(sync_request.request, expected);
    assert_eq!(async_request.request, expected);
    assert!(sync_request.effective_budget.is_none());
    assert_eq!(
        async_request.effective_budget,
        effective_budget_to_wire(options.effective_budget(), Some(DEFAULT_REQUEST_TIMEOUT))
            .unwrap(),
    );
}

#[test]
fn request_rejects_nonzero_start_and_accepts_empty_file() {
    assert!(matches!(
        build_request(&test_source(4, 2, 3)),
        Err(ClientError::InvalidFirstSliceRequest),
    ));
    assert!(build_request(&test_source(4, 0, 0)).is_ok());
}

#[test]
fn rejects_wrong_schema_minor_echo_and_unusable_response() {
    let (source, response) = fixture();
    let mut invalid = response.clone();
    invalid.schema_version = None;
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseSchema),
    ));
    assert!(matches!(
        parse_response(
            envelope(response.clone()),
            &source,
            RequestOptions::new(),
            SOURCE_EDITORCONFIG_PROTOCOL_MINOR - 1,
        ),
        Err(ClientError::InvalidResponseCorrelation),
    ));
    let mut invalid = response.clone();
    invalid.path.clear();
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));
    let mut invalid = response.clone();
    invalid.outcome = None;
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));
    for wrong_source in [wire_source(4, 0, 34), wire_source(9, 0, 35)] {
        let mut invalid = response.clone();
        invalid.source = wrong_source;
        assert!(matches!(
            parse(&source, invalid),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }
    let mut invalid = response;
    invalid.source.as_mut().unwrap().content_hash =
        Some(common::ContentHash { value: vec![8; 32] });
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));
}

#[test]
fn rejects_cross_generation_proofs_at_every_location() {
    let (source, response) = fixture();
    let stale = Some(common::GenerationId {
        value: vec![90; 20],
    });
    let mut invalid = response.clone();
    effective(&mut invalid)
        .root
        .as_mut()
        .unwrap()
        .key
        .as_mut()
        .unwrap()
        .generation = stale.clone();
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));
    let mut invalid = response.clone();
    effective(&mut invalid).properties[0]
        .evidence
        .as_mut()
        .unwrap()
        .value
        .as_mut()
        .unwrap()
        .generation = stale.clone();
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));

    let mut invalid = response;
    let daemon::source_editor_config_derivation::Kind::IndentSizeFromTabWidth(rule) =
        effective(&mut invalid).properties[1]
            .derivation
            .as_mut()
            .unwrap()
            .kind
            .as_mut()
            .unwrap()
    else {
        panic!("fixture needs a tab request");
    };
    rule.tab_request
        .as_mut()
        .unwrap()
        .section
        .as_mut()
        .unwrap()
        .generation = stale;
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));
}

#[test]
fn enforces_proof_order_property_uniqueness_closed_values_and_result_limit() {
    let (source, response) = fixture();
    let mut invalid = response.clone();
    effective(&mut invalid).properties.reverse();
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));
    let mut invalid = response.clone();
    effective(&mut invalid).properties[1].name = "charset".to_owned();
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));
    for kind in [Value::Choice(0), Value::Choice(11), Value::Columns(0)] {
        let mut invalid = response.clone();
        effective(&mut invalid).properties[0].value =
            Some(daemon::SourceEditorConfigValue { kind: Some(kind) });
        assert!(matches!(
            parse(&source, invalid),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }
    let mut invalid = response.clone();
    effective(&mut invalid).properties[0]
        .evidence
        .as_mut()
        .unwrap()
        .key = wire_source(5, 11, 14);
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));
    let mut invalid = response.clone();
    effective(&mut invalid).properties[0]
        .evidence
        .as_mut()
        .unwrap()
        .value = wire_source(4, 36, 38);
    assert!(matches!(
        parse(&source, invalid),
        Err(ClientError::InvalidResponseCorrelation)
    ));

    let mut limits = valid_effective_budget_limits();
    limits.results = 1;
    let options =
        RequestOptions::new().with_effective_budget(EffectiveBudget::new(limits).unwrap());
    assert!(matches!(
        parse_response(
            envelope(response),
            &source,
            options,
            SOURCE_EDITORCONFIG_PROTOCOL_MINOR
        ),
        Err(ClientError::InvalidResponseCorrelation),
    ));
}

#[test]
fn retains_empty_effective_unobserved_and_authenticated_unsupported_as_distinct() {
    let (source, mut response) = fixture();
    effective(&mut response).properties.clear();
    let result = parse(&source, response.clone()).unwrap();
    assert!(matches!(
        result.outcome,
        SourceEditorConfigOutcome::Effective { settings } if settings.properties.is_empty(),
    ));
    response.outcome = Some(Outcome::Unknown(daemon::SourceEditorConfigUnknown {
        reason: Some(Reason::UnobservedAncestry(
            daemon::SourceEditorConfigMarker {},
        )),
    }));
    assert_eq!(
        serde_json::to_value(parse(&source, response.clone()).unwrap().outcome).unwrap(),
        serde_json::json!({"status": "unknown", "reason": {"kind": "unobserved_ancestry"}}),
    );

    let unsupported = |reason, source| {
        Some(Outcome::Unknown(daemon::SourceEditorConfigUnknown {
            reason: Some(Reason::Evaluation(
                daemon::SourceEditorConfigEvaluationUnknown {
                    kind: Some(Evaluation::Unsupported(
                        daemon::SourceEditorConfigUnsupported {
                            directory: String::new(),
                            reason,
                            source,
                        },
                    )),
                },
            )),
        }))
    };
    let glob = daemon::SourceEditorConfigParseFailure::Glob as i32;
    response.outcome = unsupported(glob, wire_source(5, 0, 26));
    assert!(matches!(
        parse(&source, response.clone()).unwrap().outcome,
        SourceEditorConfigOutcome::Unknown {
            reason: SourceEditorConfigUnknown::Evaluation(EditorConfigUnknown::Unsupported {
                reason: EditorConfigParseFailure::Glob,
                ..
            }),
        }
    ));

    response.outcome = unsupported(0, wire_source(5, 0, 26));
    assert!(matches!(
        parse(&source, response.clone()),
        Err(ClientError::InvalidResponseCorrelation)
    ));
    let stale = wire_source(5, 0, 26).map(|mut value| {
        value.generation = Some(common::GenerationId {
            value: vec![90; 20],
        });
        value
    });
    response.outcome = unsupported(glob, stale);
    assert!(matches!(
        parse(&source, response),
        Err(ClientError::InvalidResponseCorrelation)
    ));
}
