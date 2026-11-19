//! The property gate preserves ingress-validated package identity and role.
//! Raw-packet mutations exercise its independent retained-capture cross-check;
//! service tests separately run the same material through typed ingress.

use super::*;
use rootlight_ids::{FactId, GenerationId, RepositoryId, content_hash};
use rootlight_ir::FactEvidence;
use serde_json::json;

fn material() -> Value {
    serde_json::from_str(include_str!("fixture.json")).unwrap()
}

fn configuration() -> FileRecord {
    FileRecord {
        id: FileId::from_bytes([1; 20]),
        repository: RepositoryId::from_bytes([2; 16]),
        generation: GenerationId::from_bytes([3; 20]),
        path: "tsconfig.json".to_owned(),
        path_locator: None,
        content_hash: content_hash(b"{}"),
        byte_length: 2,
        language: "json".to_owned(),
        encoding: "utf-8".to_owned(),
        generated: false,
        provenance: FactId::from_bytes([4; 20]),
        evidence: FactEvidence {
            source: None,
            derivation: Vec::new(),
        },
    }
}

fn packets(file: &FileRecord) -> (Value, Value) {
    let data = material();
    let declaration = &data["inventory"]["files"][0];
    let metadata = &data["inventory"]["files"][1];
    let lookup = |row: &Value| {
        json!({"operation":"read_file","path":row["path"],
        "outcome":"present","content_hash":row["content_hash"],"sha256":row["sha256"],
        "origin":"package_context","context_digest":data["inventory"]["sha256"]})
    };
    let request = json!({"libraries":[],"profiles":[{"id":"selected","config_path":"tsconfig.json"}],
        "sources":[{"path":file.path,"text":"{}","file_id":file.id.to_string(),
            "content_hash":file.content_hash.to_string()}],
        "limits":{"max_lookups":16},"package_context":data["request"]});
    let response = json!({"package_context":data["inventory"],"programs":[{"id":"selected",
        "config_path":"tsconfig.json","effective_options":{"noEmit":true},
        "configuration_diagnostics":[],"configuration_lookup_end":1,"lookup_start":0,"lookup_end":3,
        "source_files":[{"path":"/__rootlight_project__/tsconfig.json","origin":"project",
            "file_id":file.id.to_string(),"content_hash":file.content_hash.to_string()},
            {"path":declaration["path"],"origin":"package_context","content_hash":declaration["content_hash"],"sha256":declaration["sha256"]}],
        "property_bindings":[]}],"lookups":[{"operation":"read_file","path":"/__rootlight_project__/tsconfig.json",
            "outcome":"present","content_hash":file.content_hash.to_string()},lookup(metadata),lookup(declaration)]});
    (request, response)
}

fn admitted(request: &Value, response: &Value, file: &FileRecord) -> Option<bool> {
    let files = BTreeMap::from([(file.id, file)]);
    let cancellation = Cancellation::new();
    let json = crate::typescript::compiler::CaptureJson::parse(
        &serde_json::to_vec(request).unwrap(),
        &serde_json::to_vec(response).unwrap(),
        &cancellation,
    )
    .unwrap()?;
    let frame = crate::typescript::program::Frame::build(&json, &files, &cancellation).unwrap()?;
    super::super::property_programs(&frame, &files, &cancellation)
        .unwrap()
        .map(|programs| {
            assert_eq!(programs.len(), 1);
            assert_eq!(programs[0].frame.members, BTreeSet::from([file.id]));
            programs[0].profile.is_some()
        })
}

#[test]
fn interned_package_trace_preserves_profile_scope_and_exact_read_witnesses() {
    let file = configuration();
    let (mut request, mut response) = packets(&file);
    request["lookup_encoding"] = json!("interned");
    request["limits"]["max_lookups"] = json!(MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS);
    response["lookup_encoding"] = json!("interned");
    response["lookup_rows"] = response["lookups"].take();
    response["lookups"] = json!([0, 1, 2, 1, 2]);
    response["programs"][0]["lookup_end"] = json!(5);
    assert_eq!(admitted(&request, &response, &file), Some(true));

    let mut forged = response.clone();
    forged["lookup_rows"][1]["context_digest"] = json!("f".repeat(64));
    assert_eq!(admitted(&request, &forged, &file), Some(false));

    let mut config = response.clone();
    config["programs"][0]["configuration_lookup_end"] = json!(2);
    assert_eq!(admitted(&request, &config, &file), Some(false));

    let mut uncovered = response.clone();
    uncovered["programs"][0]["lookup_end"] = json!(4);
    assert_eq!(admitted(&request, &uncovered, &file), None);

    request["limits"]["max_lookups"] = json!(4);
    assert_eq!(admitted(&request, &response, &file), None);
}

#[test]
fn virtual_node_specifier_probes_preserve_only_hashless_negative_occupancy() {
    let file = configuration();
    let (request, mut response) = packets(&file);
    let seal = response["package_context"]["sha256"].clone();
    let project = "/__rootlight_project__/node:worker_threads.ts";
    let package = "/__rootlight_project__/node_modules/node:fs/promises";
    response["lookups"].as_array_mut().unwrap().extend([
        json!({"operation":"file_exists","path":project,"outcome":"known_absent"}),
        json!({"operation":"directory_exists","path":package,"outcome":"known_absent",
            "origin":"package_context","context_digest":seal}),
    ]);
    response["programs"][0]["lookup_end"] = json!(5);
    assert_eq!(admitted(&request, &response, &file), Some(true));
    assert!(!package_path(package));

    for (index, field, invalid) in [
        (3, "outcome", json!("present")),
        (3, "operation", json!("read_file")),
        (
            3,
            "path",
            json!("/__rootlight_tool__/node:worker_threads.ts"),
        ),
        (3, "path", json!(package)),
        (4, "outcome", json!("present")),
        (4, "operation", json!("realpath")),
        (4, "content_hash", json!("claimed-body")),
        (4, "sha256", json!(null)),
        (4, "context_digest", json!("b".repeat(64))),
        (4, "path", json!(project)),
        (4, "path", json!("/node_modules/node:fs/promises")),
    ] {
        let mut forged = response.clone();
        forged["lookups"][index][field] = invalid;
        assert_eq!(admitted(&request, &forged, &file), Some(false), "{field}");
    }
}

#[test]
fn package_members_and_reads_correlate_without_entering_project_membership() {
    let file = configuration();
    let (request, response) = packets(&file);
    assert_eq!(admitted(&request, &response, &file), Some(true));
    let context = Context::new(
        &request,
        &response,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &Cancellation::new(),
    )
    .unwrap()
    .unwrap();
    assert!(context.member(&response["programs"][0]["source_files"][1]));
    assert!(context.read(&response["lookups"][1]));
    assert!(context.read(&response["lookups"][2]));
}

#[test]
fn package_members_cannot_donate_metadata_native_ids_unknown_paths_or_stale_hashes() {
    let file = configuration();
    let (request, response) = packets(&file);
    for change in 0..6 {
        let mut result = response.clone();
        let member = &mut result["programs"][0]["source_files"][1];
        match change {
            0 => member["file_id"] = json!(file.id.to_string()),
            1 => member["file_id"] = Value::Null,
            2 => member["content_hash"] = json!("stale"),
            3 => member["sha256"] = json!("0".repeat(64)),
            4 => member["path"] = json!("/__rootlight_project__/node_modules/unknown/index.d.ts"),
            _ => {
                let metadata = &request["package_context"]["files"][1];
                member["path"] = metadata["path"].clone();
                member["content_hash"] = metadata["content_hash"].clone();
                member["sha256"] = metadata["sha256"].clone();
            }
        }
        assert_eq!(
            admitted(&request, &result, &file),
            None,
            "mutation {change}"
        );
    }
}

#[test]
fn package_reads_require_all_markers_and_cannot_suppress_unavailable_context() {
    let file = configuration();
    let (request, response) = packets(&file);
    for change in 0..8 {
        let mut result = response.clone();
        let lookup = &mut result["lookups"][2];
        match change {
            0 => {
                lookup.as_object_mut().unwrap().remove("origin");
            }
            1 => lookup["context_digest"] = json!("0".repeat(64)),
            2 => lookup["content_hash"] = json!("stale"),
            3 => {
                lookup.as_object_mut().unwrap().remove("sha256");
            }
            4 => lookup["path"] = json!("/__rootlight_project__/node_modules/unknown/index.d.ts"),
            5 => {
                *lookup = json!({"operation":"read_file","path":"/__rootlight_project__/node_modules/unavailable/index.d.ts",
                    "outcome":"not_admitted","origin":"package_context","context_digest":response["package_context"]["sha256"]});
            }
            6 => {
                lookup["outcome"] = json!("known_absent");
                lookup.as_object_mut().unwrap().remove("content_hash");
                lookup.as_object_mut().unwrap().remove("sha256");
            }
            _ => lookup["operation"] = json!("directory_exists"),
        }
        assert_eq!(
            admitted(&request, &result, &file),
            Some(false),
            "mutation {change}"
        );
    }
    let mut configuration_read = response;
    configuration_read["programs"][0]["configuration_lookup_end"] = json!(2);
    assert_eq!(admitted(&request, &configuration_read, &file), Some(false));
}

#[test]
fn package_echo_membership_and_complete_program_lookup_partition_are_required() {
    let file = configuration();
    let (request, response) = packets(&file);
    for change in 0..7 {
        let mut result = response.clone();
        match change {
            0 => {
                result.as_object_mut().unwrap().remove("package_context");
            }
            1 => result["package_context"]["files"][0]["bytes"] = json!(12),
            2 => result["package_context"]["files"][0]["content_hash"] = json!("stale"),
            3 => result["package_context"]["directories"][0]["complete"] = json!(false),
            4 => result["programs"][0]["lookup_end"] = json!(2),
            5 => result["programs"][0]["lookup_start"] = json!(1),
            _ => result["package_context"]["sha256"] = Value::Null,
        }
        assert_eq!(
            admitted(&request, &result, &file),
            None,
            "mutation {change}"
        );
    }
    let mut duplicate = request.clone();
    let row = duplicate["package_context"]["files"][0].clone();
    duplicate["package_context"]["files"]
        .as_array_mut()
        .unwrap()
        .push(row.clone());
    let mut echo = response.clone();
    echo["package_context"]["files"].as_array_mut().unwrap().push(json!({"path":row["path"],"kind":row["kind"],"bytes":row["text"].as_str().unwrap().len(),"content_hash":row["content_hash"],"sha256":row["sha256"]}));
    assert_eq!(admitted(&duplicate, &echo, &file), None);
}

#[test]
fn package_index_work_is_bounded_reserved_once_and_cancellable() {
    let file = configuration();
    let (request, mut response) = packets(&file);
    let package_work = work(&request).unwrap();
    assert_eq!(package_work, 12);
    let program_work = |response: &Value| {
        let view = crate::typescript::compiler::CaptureJson::parse(
            &serde_json::to_vec(&request).unwrap(),
            &serde_json::to_vec(response).unwrap(),
            &Cancellation::new(),
        )
        .unwrap()?;
        super::super::program_work(&view)
    };
    let initial = program_work(&response).unwrap();
    let mut budget = ResolutionWorkBudget::new(initial - 1);
    assert!(budget.consume_many(initial).is_err());
    assert_eq!(budget.remaining(), initial - 1);
    response["programs"][0]["property_bindings"] = json!([{}, {}, {}]);
    assert_eq!(program_work(&response), Some(initial + 3));
    let cancellation = Cancellation::new();
    cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(
        Context::new(
            &request,
            &response,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &cancellation
        )
        .is_err()
    );
    let mut too_large = request;
    too_large["package_context"]["files"][0]["text"] = json!("x".repeat(1024 * 1024 + 1));
    assert_eq!(work(&too_large), None);
}

#[test]
fn legacy_packets_keep_absent_context_and_unsolicited_or_null_context_is_refused() {
    let file = configuration();
    let (mut request, mut response) = packets(&file);
    request.as_object_mut().unwrap().remove("package_context");
    assert!(
        Context::new(
            &request,
            &response,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &Cancellation::new()
        )
        .unwrap()
        .is_none()
    );
    response.as_object_mut().unwrap().remove("package_context");
    assert!(
        Context::new(
            &request,
            &response,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &Cancellation::new()
        )
        .unwrap()
        .is_some()
    );
    request["package_context"] = Value::Null;
    assert_eq!(work(&request), None);
}

#[test]
fn occupancy_only_lookups_never_supply_a_body_or_complete_an_unadmitted_profile() {
    let file = configuration();
    let (mut request, mut response) = packets(&file);
    let context = &mut request["package_context"];
    context["schema"] = json!(OCCUPANCY_SCHEMA);
    let directory = &mut context["directories"][1];
    directory["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"runtime.js","kind":"file"}));
    directory["sha256"] = json!("b6638cba24ee7091cdcbc70d8a8614ba91591cca14e8ea6ff9ade6b062069c2c");
    response["package_context"]["schema"] = context["schema"].clone();
    response["package_context"]["directories"] = context["directories"].clone();
    let seal = "882405524b146bbc0ebde1a8a85c373f59d8c95b740de5bc046ca9948c532f05";
    response["package_context"]["sha256"] = json!(seal);
    for row in &mut response["lookups"].as_array_mut().unwrap()[1..] {
        row["context_digest"] = json!(seal);
    }
    let runtime = "/__rootlight_project__/node_modules/dep/runtime.js";
    let probe = |operation, outcome| {
        json!({
            "operation": operation, "path": runtime, "outcome": outcome,
            "origin": "package_context", "context_digest": seal
        })
    };
    response["lookups"].as_array_mut().unwrap().extend([
        probe("file_exists", "present"),
        probe("directory_exists", "known_absent"),
    ]);
    response["programs"][0]["lookup_end"] = json!(5);
    assert_eq!(admitted(&request, &response, &file), Some(true));

    for (position, change) in [
        (3, probe("read_file", "present")),
        (3, probe("realpath", "present")),
        (4, probe("get_directories", "known_absent")),
        (3, probe("read_file", "not_admitted")),
        (3, probe("realpath", "not_admitted")),
        (
            3,
            json!({"operation":"file_exists","path":runtime,"outcome":"present"}),
        ),
        (
            3,
            json!({"operation":"file_exists","path":runtime,"outcome":"present",
                  "origin":"package_context","context_digest":seal,"content_hash":"forged"}),
        ),
        (
            3,
            json!({"operation":"file_exists","path":runtime,"outcome":"present",
                  "origin":"package_context","context_digest":"0".repeat(64)}),
        ),
        (
            3,
            json!({"operation":"file_exists","path":"/__rootlight_project__/node_modules/unavailable",
                  "outcome":"present","origin":"package_context","context_digest":seal}),
        ),
    ] {
        let mut forged = response.clone();
        forged["lookups"][position] = change;
        assert_eq!(
            admitted(&request, &forged, &file),
            Some(false),
            "{position}"
        );
    }
    let mut member = response["programs"][0]["source_files"][1].clone();
    member["path"] = json!(runtime);
    response["programs"][0]["source_files"]
        .as_array_mut()
        .unwrap()
        .push(member);
    assert_eq!(admitted(&request, &response, &file), None);
}

#[test]
fn explicit_virtual_realpaths_complete_only_their_own_operations() {
    let file = configuration();
    let (mut request, mut response) = packets(&file);
    let runtime = "/__rootlight_project__/node_modules/dep/runtime.js";
    let unwitnessed = "/__rootlight_project__/node_modules/dep/unwitnessed.js";
    let data = &mut request["package_context"];
    data["schema"] = json!(OCCUPANCY_SCHEMA);
    data["virtual_realpaths"] = json!([runtime]);
    let directory = &mut data["directories"][1];
    directory["entries"].as_array_mut().unwrap().extend([
        json!({"name":"runtime.js","kind":"file"}),
        json!({"name":"unwitnessed.js","kind":"file"}),
    ]);
    directory["sha256"] = json!("37e6504113ddc78a1a21452da17dcebc9f0db8170bb8b5643b59d1f408e607ab");
    let inventory = &mut response["package_context"];
    for name in ["schema", "directories", "virtual_realpaths"] {
        inventory[name] = data[name].clone();
    }
    let seal = "25c09fcb62f77f838bcae290428d5c01fc3095e245b750ed8b3d2b1eef841c4e";
    inventory["sha256"] = json!(seal);
    for row in &mut response["lookups"].as_array_mut().unwrap()[1..] {
        row["context_digest"] = json!(seal);
    }
    let witness = json!({"operation":"realpath","path":runtime,"outcome":"present",
        "origin":"package_context","context_digest":seal});
    response["lookups"]
        .as_array_mut()
        .unwrap()
        .push(witness.clone());
    response["programs"][0]["lookup_end"] = json!(4);
    assert_eq!(admitted(&request, &response, &file), Some(true));

    for (key, value) in [
        ("path", json!(unwitnessed)),
        ("operation", json!("read_file")),
        ("sha256", json!("a".repeat(64))),
        ("context_digest", json!("0".repeat(64))),
    ] {
        let mut forged = response.clone();
        forged["lookups"][3][key] = value;
        assert_eq!(admitted(&request, &forged, &file), Some(false), "{key}");
    }
    let mut unavailable = response.clone();
    unavailable["lookups"][3]["operation"] = json!("read_file");
    unavailable["lookups"][3]["outcome"] = json!("not_admitted");
    assert_eq!(admitted(&request, &unavailable, &file), Some(false));

    let mut omitted = request.clone();
    omitted["package_context"]
        .as_object_mut()
        .unwrap()
        .remove("virtual_realpaths");
    response["package_context"]
        .as_object_mut()
        .unwrap()
        .remove("virtual_realpaths");
    assert_eq!(admitted(&omitted, &response, &file), Some(false));
    let mut forged = request;
    forged["package_context"]["virtual_realpaths"] = json!([runtime, runtime]);
    response["package_context"]["virtual_realpaths"] = json!([runtime, runtime]);
    assert_eq!(admitted(&forged, &response, &file), None);
}
