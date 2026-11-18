//! Strict interned transport must preserve the existing literal capture semantics.
//! Mutations stay on the wire so duplicate fields and malformed ordinals cannot
//! disappear through an intermediate JSON value before the decoder sees them.

use serde_json::{Value, json};

use super::*;

fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult, Value) {
    let (mut request, mut result) = super::fixture();
    request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
    let rows = serde_json::to_value(&result.lookups).unwrap();
    result.lookups.extend([
        result.lookups[2].clone(),
        result.lookups[0].clone(),
        result.lookups[3].clone(),
    ]);
    result.programs[0].lookup_end = result.lookups.len();
    let mut packet = serde_json::to_value(&result).unwrap();
    packet["lookup_encoding"] = json!("interned");
    packet["lookup_rows"] = rows;
    packet["lookups"] = json!([0, 1, 2, 3, 2, 0, 3]);
    (request, result, packet)
}

fn decode_packet(
    request: &TypeScriptProgramRequest,
    packet: &Value,
) -> Result<TypeScriptProgramResult, TypeScriptProgramError> {
    decode_typescript_program_result(
        request,
        &serde_json::to_vec(packet).unwrap(),
        &Cancellation::new(),
    )
}

#[test]
fn interned_capture_preserves_every_logical_row_and_original_positional_ranges() {
    let (request, expected, packet) = fixture();
    let decoded = decode_packet(&request, &packet).unwrap();
    assert_eq!(decoded, expected);
    assert_eq!(decoded.lookups.len(), 7);
    assert_eq!(decoded.programs[0].lookup_end, 7);
    assert_eq!(decoded.programs[0].imports[0].lookup_start, 2);
    assert_eq!(decoded.programs[0].imports[0].lookup_end, 4);
    let public = serde_json::to_value(&decoded).unwrap();
    assert!(public.get("lookup_encoding").is_none());
    assert!(public.get("lookup_rows").is_none());
    assert!(public["lookups"][0].is_object());
}

#[test]
fn lookup_encoding_is_explicit_immutable_and_absent_on_legacy_requests() {
    let (mut request, expected, packet) = fixture();
    assert!(super::decode(&request, &expected).is_err());
    request.lookup_encoding = None;
    assert!(decode_packet(&request, &packet).is_err());
    assert_eq!(super::decode(&request, &expected).unwrap(), expected);
    let encoded = request.encode(&Cancellation::new()).unwrap();
    let value: Value = serde_json::from_slice(&encoded).unwrap();
    assert!(value.get("lookup_encoding").is_none());
    for value in [Value::Null, json!("literal"), json!("other"), json!(0)] {
        let mut changed: Value = serde_json::from_slice(&encoded).unwrap();
        changed["lookup_encoding"] = value;
        assert!(serde_json::from_value::<TypeScriptProgramRequest>(changed).is_err());
    }
}

#[test]
fn interned_capture_refuses_missing_unknown_or_null_encoding_and_wire_fields() {
    let (request, _, packet) = fixture();
    for field in ["lookup_encoding", "lookup_rows", "lookups"] {
        let mut missing = packet.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            decode_packet(&request, &missing).is_err(),
            "missing {field}"
        );
        let mut null = packet.clone();
        null[field] = Value::Null;
        assert!(decode_packet(&request, &null).is_err(), "null {field}");
    }
    let mut unknown = packet.clone();
    unknown["lookup_encoding"] = json!("other");
    assert!(decode_packet(&request, &unknown).is_err());
    let mut field = packet;
    field["undeclared_lookup_metadata"] = json!(true);
    assert!(decode_packet(&request, &field).is_err());
}

#[test]
fn interned_capture_refuses_non_integer_mixed_and_foreign_dictionary_positions() {
    let (request, _, packet) = fixture();
    for invalid in [
        json!(-1),
        json!(1.0),
        json!(true),
        json!("1"),
        Value::Null,
        json!(u64::from(u32::MAX) + 1),
        json!({"operation":"read_file"}),
        json!(4),
    ] {
        let mut changed = packet.clone();
        changed["lookups"][1] = invalid;
        assert!(decode_packet(&request, &changed).is_err());
    }
}

#[test]
fn interned_capture_requires_unique_used_rows_in_exact_first_use_order() {
    let (request, _, packet) = fixture();
    let mut duplicate = packet.clone();
    let row = duplicate["lookup_rows"][0].clone();
    duplicate["lookup_rows"].as_array_mut().unwrap().push(row);
    duplicate["lookups"].as_array_mut().unwrap().push(json!(4));
    duplicate["programs"][0]["lookup_end"] = json!(8);
    assert!(decode_packet(&request, &duplicate).is_err());

    let mut unused = packet.clone();
    unused["lookup_rows"].as_array_mut().unwrap().push(json!({
        "operation":"directory_exists","path":"/not-captured","outcome":"not_admitted"
    }));
    assert!(decode_packet(&request, &unused).is_err());

    let mut reordered = packet;
    reordered["lookup_rows"].as_array_mut().unwrap().swap(0, 1);
    reordered["lookups"] = json!([1, 0, 2, 3, 2, 1, 3]);
    assert!(decode_packet(&request, &reordered).is_err());
}

#[test]
fn interned_capture_keeps_strict_serde_duplicate_and_unknown_field_refusal() {
    let (request, _, packet) = fixture();
    let encoded = serde_json::to_string(&packet).unwrap();
    for malformed in [
        encoded.replacen(
            "\"lookup_encoding\":\"interned\"",
            "\"lookup_encoding\":\"interned\",\"lookup_encoding\":\"interned\"",
            1,
        ),
        encoded.replacen("\"lookup_rows\":", "\"lookup_rows\":[],\"lookup_rows\":", 1),
        encoded.replacen("\"lookups\":", "\"lookups\":[],\"lookups\":", 1),
        encoded.replacen(
            "\"operation\":\"read_file\"",
            "\"operation\":\"read_file\",\"operation\":\"read_file\"",
            1,
        ),
        encoded.replacen(
            "\"operation\":",
            "\"unknown_row_field\":true,\"operation\":",
            1,
        ),
    ] {
        assert_ne!(malformed, encoded);
        assert!(
            decode_typescript_program_result(&request, malformed.as_bytes(), &Cancellation::new())
                .is_err()
        );
    }
    let request = serde_json::to_string(&request).unwrap();
    let duplicate = request.replacen(
        "\"lookup_encoding\":\"interned\"",
        "\"lookup_encoding\":\"interned\",\"lookup_encoding\":\"interned\"",
        1,
    );
    assert_ne!(duplicate, request);
    assert!(serde_json::from_str::<TypeScriptProgramRequest>(&duplicate).is_err());
}

#[test]
fn interned_capture_does_not_reconstruct_positive_file_hashes() {
    let (request, _, packet) = fixture();
    let mut absent = packet.clone();
    absent["lookup_rows"][0]
        .as_object_mut()
        .unwrap()
        .remove("content_hash");
    assert!(decode_packet(&request, &absent).is_err());
    let mut stale = packet.clone();
    stale["lookup_rows"][0]["content_hash"] = json!("different-source");
    assert!(decode_packet(&request, &stale).is_err());
    for field in ["content_hash", "origin", "context_digest", "sha256"] {
        let mut null = packet.clone();
        null["lookup_rows"][3][field] = Value::Null;
        assert!(decode_packet(&request, &null).is_err(), "null {field}");
    }
    let (literal_request, literal) = super::fixture();
    let mut legacy = serde_json::to_value(&literal).unwrap();
    legacy["lookups"][3]["content_hash"] = Value::Null;
    assert_eq!(decode_packet(&literal_request, &legacy).unwrap(), literal);
}

#[test]
fn interned_capture_checks_program_import_and_configuration_ranges_on_logical_positions() {
    let (request, _, packet) = fixture();
    for changed in [
        ("lookup_start", 1),
        ("lookup_end", 8),
        ("configuration_lookup_end", 8),
    ] {
        let mut altered = packet.clone();
        altered["programs"][0][changed.0] = json!(changed.1);
        assert!(decode_packet(&request, &altered).is_err());
    }
    let mut altered = packet;
    altered["programs"][0]["imports"][0]["lookup_end"] = json!(8);
    assert!(decode_packet(&request, &altered).is_err());
}

#[test]
fn interned_capture_preserves_existing_identity_source_and_role_refusals() {
    let (request, _, packet) = fixture();
    for field in [
        "schema",
        "scope",
        "request_id",
        "compiler_version",
        "bundle_digest",
    ] {
        let mut changed = packet.clone();
        changed[field] = json!("foreign");
        assert!(decode_packet(&request, &changed).is_err(), "{field}");
    }
    for mutate in [
        |packet: &mut Value| packet["programs"][0]["id"] = json!("foreign"),
        |packet: &mut Value| packet["programs"][0]["config_path"] = json!("other.json"),
        |packet: &mut Value| packet["programs"][0]["root_files"][0] = json!("/foreign.ts"),
        |packet: &mut Value| packet["programs"][0]["source_files"][0]["file_id"] = json!("foreign"),
        |packet: &mut Value| {
            packet["programs"][0]["source_files"][0]["origin"] = json!("compiler_library")
        },
        |packet: &mut Value| packet["programs"][0]["imports"][0]["literal_end"] = json!(usize::MAX),
        |packet: &mut Value| packet["lookup_rows"][0]["path"] = json!("/foreign.ts"),
    ] {
        let mut changed = packet.clone();
        mutate(&mut changed);
        assert!(decode_packet(&request, &changed).is_err());
    }
}

#[test]
fn interned_capture_accepts_a_genuinely_empty_dictionary_and_trace() {
    let (mut request, mut expected) = super::fixture();
    request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
    expected.lookups.clear();
    expected.programs[0].imports.clear();
    expected.programs[0].lookup_end = 0;
    let mut packet = serde_json::to_value(&expected).unwrap();
    packet["lookup_encoding"] = json!("interned");
    packet["lookup_rows"] = json!([]);
    assert_eq!(decode_packet(&request, &packet).unwrap(), expected);
}

#[test]
fn interned_lookup_caps_are_opt_in_and_charge_logical_repetitions() {
    let (mut request, _, mut packet) = fixture();
    request.limits.max_lookups = rootlight_ir::MAX_TYPESCRIPT_PROGRAM_LITERAL_LOOKUPS + 1;
    assert!(request.validate(&Cancellation::new()).is_ok());
    request.lookup_encoding = None;
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
    request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
    request.limits.max_lookups = rootlight_ir::MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS + 1;
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
    request.limits.max_lookups = rootlight_ir::MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS;
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    let mut positions = vec![0_u32; request.limits.max_lookups];
    positions[..4].copy_from_slice(&[0, 1, 2, 3]);
    packet["lookups"] = json!(positions);
    packet["programs"][0]["lookup_end"] = json!(request.limits.max_lookups);
    let accepted = decode_packet(&request, &packet).unwrap();
    assert_eq!(accepted.lookups.len(), request.limits.max_lookups);
    assert_eq!(accepted.lookups.last(), accepted.lookups.first());
    request.limits.max_lookups -= 1;
    assert!(decode_packet(&request, &packet).is_err());
    request.limits.max_lookups += 1;
    packet["lookups"].as_array_mut().unwrap().push(json!(0));
    packet["programs"][0]["lookup_end"] = json!(request.limits.max_lookups + 1);
    assert!(matches!(
        decode_packet(&request, &packet),
        Err(TypeScriptProgramError::Json(_))
    ));
}

#[test]
fn interned_capture_refuses_expansion_bombs_and_keeps_the_emitted_packet_limit() {
    let (mut request, _, mut packet) = fixture();
    request.limits.max_lookups = rootlight_ir::MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS;
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    request.sources[0].content_hash = "h".repeat(256);
    packet["lookup_rows"][0]["content_hash"] = json!(request.sources[0].content_hash);
    let mut positions = vec![0_u32; request.limits.max_lookups];
    positions[..4].copy_from_slice(&[0, 1, 2, 3]);
    packet["lookups"] = json!(positions);
    packet["programs"][0]["lookup_end"] = json!(request.limits.max_lookups);
    assert!(request.validate(&Cancellation::new()).is_ok());
    assert!(matches!(
        decode_packet(&request, &packet),
        Err(TypeScriptProgramError::Limit)
    ));
    let (mut request, _, packet) = fixture();
    request.limits.max_output_bytes = serde_json::to_vec(&packet).unwrap().len() - 1;
    assert!(matches!(
        decode_packet(&request, &packet),
        Err(TypeScriptProgramError::Limit)
    ));
}

#[test]
fn interned_capture_preserves_package_origin_inventory_and_text_seals() {
    let (mut request, mut result) = super::package_context::fixture();
    request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
    let file = &request.package_context.as_ref().unwrap().files[0];
    result.lookups.push(TypeScriptProgramLookup {
        operation: TypeScriptProgramLookupOperation::ReadFile,
        path: file.path.clone(),
        outcome: TypeScriptProgramLookupOutcome::Present,
        content_hash: Some(file.content_hash.clone()),
        origin: Some(TypeScriptProgramLookupOrigin::PackageContext),
        context_digest: Some(result.package_context.as_ref().unwrap().sha256.clone()),
        sha256: Some(file.sha256.clone()),
    });
    result.programs[0].lookup_end = result.lookups.len();
    let mut packet = serde_json::to_value(&result).unwrap();
    packet["lookup_encoding"] = json!("interned");
    packet["lookup_rows"] = packet["lookups"].clone();
    packet["lookups"] = json!([0, 1, 2, 3, 4]);
    assert_eq!(decode_packet(&request, &packet).unwrap(), result);
    for field in ["origin", "context_digest", "sha256", "content_hash"] {
        let mut missing = packet.clone();
        missing["lookup_rows"][4]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(
            decode_packet(&request, &missing).is_err(),
            "missing {field}"
        );
        let mut forged = packet.clone();
        forged["lookup_rows"][4][field] = json!("forged");
        assert!(decode_packet(&request, &forged).is_err(), "forged {field}");
    }
}

#[test]
fn interned_capture_honors_cancellation_before_returning_a_public_capture() {
    let (request, _, packet) = fixture();
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&packet).unwrap(),
            &cancellation
        ),
        Err(TypeScriptProgramError::Cancelled(_))
    ));
}
