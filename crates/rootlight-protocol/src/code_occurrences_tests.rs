//! Additive exact-source occurrence wire tags preserve existing request encodings.

use super::*;
use generated::daemon::v1 as daemon;
use prost::Message;

#[test]
fn occurrence_tag_is_additive_and_old_source_find_tag_is_unchanged() {
    let request = daemon::RequestEnvelope {
        request: Some(daemon::request_envelope::Request::CodeOccurrences(
            daemon::CodeOccurrencesRequest::default(),
        )),
        ..Default::default()
    };
    assert_eq!(request.encode_to_vec(), [0xb2, 0x03, 0]);
    assert_eq!(
        daemon::RequestEnvelope::decode(request.encode_to_vec().as_slice()).unwrap(),
        request
    );
    let response = daemon::ResponseEnvelope {
        response: Some(daemon::response_envelope::Response::CodeOccurrences(
            daemon::CodeOccurrencesResponse::default(),
        )),
        ..Default::default()
    };
    assert_eq!(response.encode_to_vec(), [0xb2, 0x03, 0]);
    assert_eq!(
        daemon::ResponseEnvelope::decode(response.encode_to_vec().as_slice()).unwrap(),
        response
    );
    let old = daemon::RequestEnvelope {
        request: Some(daemon::request_envelope::Request::SourceFind(
            daemon::SourceFindRequest::default(),
        )),
        ..Default::default()
    };
    assert_eq!(old.encode_to_vec(), [0xaa, 0x03, 0]);
}

#[test]
fn occurrence_role_union_preserves_absence_and_present_empty() {
    let absent = daemon::CodeOccurrencesRequest::default();
    let empty = daemon::CodeOccurrencesRequest {
        roles: Some(daemon::SourceOccurrenceRoles { roles: Vec::new() }),
        ..Default::default()
    };
    assert_ne!(absent.encode_to_vec(), empty.encode_to_vec());
    assert_eq!(
        daemon::CodeOccurrencesRequest::decode(empty.encode_to_vec().as_slice())
            .unwrap()
            .roles,
        empty.roles
    );
    for role in 1..=16 {
        assert!(daemon::SourceOccurrenceRole::try_from(role).is_ok());
    }
}
