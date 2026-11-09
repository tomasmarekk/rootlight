//! Production-process evidence for structural repository indexing and status lifecycle.

mod process_support;

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

// This target starts isolated daemons concurrently, so cold offline runners
// need the same contention allowance as the other multi-process suites.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const NOOP_METADATA_WRITE_CEILING_BYTES: u64 = 4 * 1024;
const UNINDEXED_REPOSITORY: &str = "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v";

#[test]
fn invalid_repository_root_is_typed_at_stdio_boundary() {
    let fixture = process_support::private_process_tempdir("rl-invalid-root-");
    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let missing_root = fixture.path().join("missing");
    let mut mcp = McpProcess::spawn(&state_dir, &runtime_dir);

    let response = mcp.call("invalid-root", "repo.index", json!({"root": missing_root}));

    assert_public_error(&response, "INVALID_ARGUMENT");
    assert_eq!(response["result"]["isError"], true);
    assert_eq!(
        response["result"]["structuredContent"]["error"]["next_actions"],
        json!([{"action": "correct_field", "field": "root"}])
    );
    assert!(response.get("error").is_none(), "{response:#}");
    mcp.finish();
}

#[test]
fn repository_generation_and_source_queries_survive_daemon_restart() {
    let fixture = process_support::private_process_tempdir("rl-restart-");
    let repository_root = fixture.path().join("repository");
    write_repository(&repository_root, 1);
    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let daemon_binary = build_structural_daemon(&fixture.path().join("binaries"));

    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(&state_dir, &runtime_dir);
    let indexed = index_repository(&mut mcp, "restart-index", &repository_root);
    let repository_id = required_text(
        &indexed,
        &["result", "structuredContent", "data", "repository_id"],
    );
    let generation = required_text(
        &indexed,
        &[
            "result",
            "structuredContent",
            "data",
            "published_generation",
        ],
    );
    let operation_id = required_text(
        &indexed,
        &["result", "structuredContent", "data", "operation_id"],
    );
    mcp.finish();
    daemon.finish();

    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(&state_dir, &runtime_dir);

    wait_for_active_generation(&mut mcp, &repository_id, &generation);

    let status = process_support::retry_transient_busy("restart-status", |request_id| {
        mcp.call(
            request_id,
            "repo.status",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": generation,
                "include_operations": true
            }),
        )
    });
    assert_success(&status, "repo.status");
    assert_eq!(
        status["result"]["structuredContent"]["data"]["resolved_generation"],
        generation
    );
    assert!(
        status["result"]["structuredContent"]["data"]["operations"]
            .as_array()
            .expect("restart status includes requested operation history")
            .iter()
            .any(|operation| operation["operation_id"] == operation_id
                && operation["kind"] == "repository_index")
    );
    let operation = mcp.call(
        "restart-operation",
        "operation.status",
        json!({"operation_id": operation_id}),
    );
    assert_success(&operation, "operation.status");
    assert_eq!(
        operation["result"]["structuredContent"]["data"]["published_generation"],
        generation
    );

    let located = mcp.call(
        "restart-locate",
        "code.locate",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": generation,
            "query": "answer",
            "search_modes": ["exact"],
            "response_profile": "evidence"
        }),
    );
    assert_success(&located, "code.locate");
    let source_ref =
        located["result"]["structuredContent"]["data"]["matches"][0]["source_ref"].clone();
    assert!(source_ref.is_object(), "restored match has source evidence");
    let source = mcp.call(
        "restart-source",
        "source.read",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": generation,
            "references": [{"source_ref": source_ref}],
            "encoding": "utf8_lossless_when_valid"
        }),
    );
    assert_success(&source, "source.read");
    assert!(
        source["result"]["structuredContent"]["data"]["chunks"][0]["content"]
            .as_str()
            .is_some_and(|content| content.contains("answer"))
    );

    write_repository(&repository_root, 2);
    let successor = index_repository(&mut mcp, "restart-successor", &repository_root);
    let successor_generation = required_text(
        &successor,
        &[
            "result",
            "structuredContent",
            "data",
            "published_generation",
        ],
    );
    let successor_operation_id = required_text(
        &successor,
        &["result", "structuredContent", "data", "operation_id"],
    );
    assert_eq!(
        successor["result"]["structuredContent"]["data"]["repository_id"],
        repository_id
    );
    assert_eq!(
        successor["result"]["structuredContent"]["data"]["accepted_plan"]["parent_generation"],
        generation
    );
    assert_ne!(successor_generation, generation);

    mcp.finish();
    daemon.finish();

    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(&state_dir, &runtime_dir);
    let successor_status =
        process_support::retry_transient_busy("successor-restart-status", |request_id| {
            mcp.call(
                request_id,
                "repo.status",
                json!({
                    "repository": {"repository_id": repository_id},
                    "generation": "active",
                    "include_operations": true
                }),
            )
        });
    assert_success(&successor_status, "repo.status");
    assert_eq!(
        successor_status["result"]["structuredContent"]["data"]["resolved_generation"],
        successor_generation
    );
    assert_eq!(
        successor_status["result"]["structuredContent"]["generation"]["parent_generation"],
        generation
    );
    let operations = successor_status["result"]["structuredContent"]["data"]["operations"]
        .as_array()
        .expect("repo.status includes requested operation history");
    assert!(operations.len() >= 2);
    assert!(
        operations
            .iter()
            .any(|operation| { operation["operation_id"].as_str() == Some(operation_id.as_str()) })
    );
    assert!(operations.iter().any(|operation| {
        operation["operation_id"].as_str() == Some(successor_operation_id.as_str())
    }));

    mcp.finish();
    daemon.finish();
}

#[test]
fn incremental_sequence_reports_noop_edit_revert_and_reedit_truthfully() {
    assert_incremental_sequence(None);
}

#[test]
fn incremental_sequence_accounts_for_background_reedit_publication() {
    assert_incremental_sequence(Some(MutationStage::Reedit));
}

#[test]
fn incremental_sequence_accounts_for_background_edit_publication() {
    assert_incremental_sequence(Some(MutationStage::Edit));
}

#[test]
fn incremental_sequence_accounts_for_background_revert_publication() {
    assert_incremental_sequence(Some(MutationStage::Revert));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MutationStage {
    Edit,
    Revert,
    Reedit,
}

fn assert_incremental_sequence(background_stage: Option<MutationStage>) {
    let fixture = process_support::private_process_tempdir("rl-incremental-sequence-");
    let repository_root = fixture.path().join("repository");
    write_repository(&repository_root, 1);
    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let daemon_binary = build_structural_daemon(&fixture.path().join("binaries"));

    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(&state_dir, &runtime_dir);

    let initial = index_repository(&mut mcp, "incremental-initial", &repository_root);
    let initial_generation = published_generation(&initial);
    let repository_id = required_text(
        &initial,
        &["result", "structuredContent", "data", "repository_id"],
    );

    let unchanged = index_repository(&mut mcp, "incremental-unchanged", &repository_root);
    assert_eq!(published_generation(&unchanged), initial_generation);
    let unchanged_evidence =
        operation_incremental_evidence(&mut mcp, "incremental-unchanged-status", &unchanged);
    assert_retained_generation(unchanged_evidence, &unchanged);
    let unchanged_writes = operation_resources(
        &mut mcp,
        "incremental-unchanged-resources",
        &unchanged,
    )["newly_written_bytes"]
        .as_u64()
        .expect("no-op operation reports durable write traffic");
    assert!(
        unchanged_writes <= NOOP_METADATA_WRITE_CEILING_BYTES,
        "no-op write traffic {unchanged_writes} exceeded the metadata-only ceiling"
    );

    write_repository(&repository_root, 2);
    if background_stage == Some(MutationStage::Edit) {
        wait_for_background_publication(
            &mut mcp,
            &repository_id,
            &initial_generation,
            "pub fn answer() -> u32 { 2 }\n",
        );
    }
    let edited = index_repository(&mut mcp, "incremental-edit", &repository_root);
    let edited_generation = published_generation(&edited);
    assert_ne!(edited_generation, initial_generation);
    let edited_evidence =
        operation_incremental_evidence(&mut mcp, "incremental-edit-status", &edited);
    if background_stage == Some(MutationStage::Edit) {
        assert_retained_generation(edited_evidence.clone(), &edited);
    }
    let edited_work = assert_mutation_work(&mut mcp, &edited, edited_evidence.clone());
    assert!(
        edited_work["invalidation_trace"]["total_entries"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert_generation_source(&mut mcp, &edited, "pub fn answer() -> u32 { 2 }\n");

    let edited_noop = index_repository(&mut mcp, "incremental-edit-noop", &repository_root);
    assert_eq!(published_generation(&edited_noop), edited_generation);
    let edited_noop_evidence =
        operation_incremental_evidence(&mut mcp, "incremental-edit-noop-status", &edited_noop);
    assert_retained_generation(edited_noop_evidence, &edited_noop);
    assert_eq!(
        operation_incremental_evidence(&mut mcp, "incremental-edit-history", &edited),
        edited_evidence,
        "a no-op must not rewrite the earlier operation's trace"
    );

    write_repository(&repository_root, 1);
    if background_stage == Some(MutationStage::Revert) {
        wait_for_background_publication(
            &mut mcp,
            &repository_id,
            &edited_generation,
            "pub fn answer() -> u32 { 1 }\n",
        );
    }
    let reverted = index_repository(&mut mcp, "incremental-revert", &repository_root);
    let reverted_generation = published_generation(&reverted);
    assert_ne!(reverted_generation, edited_generation);
    let reverted_evidence =
        operation_incremental_evidence(&mut mcp, "incremental-revert-status", &reverted);
    if background_stage == Some(MutationStage::Revert) {
        assert_retained_generation(reverted_evidence.clone(), &reverted);
    }
    assert_mutation_work(&mut mcp, &reverted, reverted_evidence);
    assert_generation_source(&mut mcp, &reverted, "pub fn answer() -> u32 { 1 }\n");

    write_repository(&repository_root, 2);
    if background_stage == Some(MutationStage::Reedit) {
        wait_for_background_publication(
            &mut mcp,
            &repository_id,
            &reverted_generation,
            "pub fn answer() -> u32 { 2 }\n",
        );
    }
    let reedited = index_repository(&mut mcp, "incremental-reedit", &repository_root);
    let reedited_generation = published_generation(&reedited);
    assert_ne!(reedited_generation, reverted_generation);
    let reedited_evidence =
        operation_incremental_evidence(&mut mcp, "incremental-reedit-status", &reedited);
    if background_stage == Some(MutationStage::Reedit) {
        assert_retained_generation(reedited_evidence.clone(), &reedited);
    }
    assert_mutation_work(&mut mcp, &reedited, reedited_evidence);
    assert_generation_source(&mut mcp, &reedited, "pub fn answer() -> u32 { 2 }\n");

    mcp.finish();
    daemon.finish();
}

fn wait_for_background_publication(
    mcp: &mut McpProcess,
    repository_id: &str,
    previous: &str,
    expected_source: &str,
) {
    let observation_deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        let listed = mcp.call("observe-mutation-publication", "repo.list", json!({}));
        assert_success(&listed, "repo.list");
        let repository = listed["result"]["structuredContent"]["data"]["repositories"]
            .as_array()
            .expect("repository list is an array")
            .iter()
            .find(|repository| repository["repository_id"] == repository_id)
            .expect("indexed repository remains registered");
        // Semantic refinement can publish a successor without changing source.
        // Only the exact mutation bytes prove that the watcher observed the edit.
        if let Some(generation) = repository["active_generation"].as_str()
            && generation != previous
            && read_generation_source(mcp, repository_id, generation) == expected_source
        {
            return;
        }
        assert!(
            Instant::now() < observation_deadline,
            "background publication of the expected source was not observed"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn assert_mutation_work(mcp: &mut McpProcess, indexed: &Value, evidence: Value) -> Value {
    if evidence["build_strategy"] != "retained_generation" {
        assert_single_file_rebuild(evidence.clone());
        return evidence;
    }
    assert_retained_generation(evidence, indexed);
    let repository_id = required_text(
        indexed,
        &["result", "structuredContent", "data", "repository_id"],
    );
    let generation = published_generation(indexed);
    // The watcher can publish any mutation before the manual request. Bind
    // rebuild evidence to the exact returned generation's producer while the
    // manual retaining operation must independently report zero rebuilt work.
    let status = mcp.call(
        "mutation-producing-operations",
        "repo.status",
        json!({"repository": {"repository_id": repository_id}, "include_operations": true}),
    );
    assert_success(&status, "repo.status");
    for operation in status["result"]["structuredContent"]["data"]["operations"]
        .as_array()
        .expect("repository operations are listed")
    {
        let detail = mcp.call(
            "mutation-producing-operation",
            "operation.status",
            json!({"operation_id": operation["operation_id"]}),
        );
        assert_success(&detail, "operation.status");
        let data = &detail["result"]["structuredContent"]["data"];
        if data["published_generation"] == generation
            && data["incremental"]["build_strategy"] == "dependency_directed"
        {
            assert_eq!(data["operation"]["state"], "published");
            assert_eq!(data["operation"]["kind"], "repository_index");
            let producing_evidence = data["incremental"].clone();
            assert_single_file_rebuild(producing_evidence.clone());
            return producing_evidence;
        }
    }
    panic!("retained mutation generation has no single-file producing operation: {status:#}");
}

fn assert_generation_source(mcp: &mut McpProcess, indexed: &Value, expected: &str) {
    let repository_id = required_text(
        indexed,
        &["result", "structuredContent", "data", "repository_id"],
    );
    let generation = published_generation(indexed);
    assert_eq!(
        read_generation_source(mcp, &repository_id, &generation),
        expected
    );
}

fn read_generation_source(mcp: &mut McpProcess, repository_id: &str, generation: &str) -> String {
    let located = mcp.call(
        "mutation-source-locate",
        "code.locate",
        json!({"repository": {"repository_id": repository_id}, "generation": generation,
            "query": "src/lib.rs", "search_modes": ["path"], "kinds": ["file"],
            "scope": {"paths": ["src/lib.rs"]}, "response_profile": "evidence"}),
    );
    assert_success(&located, "code.locate");
    let matches = located["result"]["structuredContent"]["data"]["matches"]
        .as_array()
        .expect("generation source matches are listed");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["path"], "src/lib.rs");
    assert_eq!(matches[0]["kind"], "file");
    let source_ref = &matches[0]["source_ref"];
    assert_eq!(source_ref["generation"], generation);
    assert_eq!(source_ref["repository"], repository_id);
    let source = mcp.call(
        "mutation-source-read",
        "source.read",
        json!({"repository": {"repository_id": repository_id}, "generation": generation,
            "references": [{"source_ref": source_ref}], "encoding": "utf8_lossless_when_valid"}),
    );
    assert_success(&source, "source.read");
    let chunks = source["result"]["structuredContent"]["data"]["chunks"]
        .as_array()
        .expect("source chunks are returned");
    assert_eq!(chunks.len(), 1);
    chunks[0]["content"]
        .as_str()
        .expect("source content is lossless text")
        .to_owned()
}

#[test]
fn repository_lifecycle_is_generation_exact_and_preflights_unsupported_controls() {
    assert_repository_lifecycle(false);
}

#[test]
fn repository_lifecycle_preserves_session_history_with_background_noop() {
    assert_repository_lifecycle(true);
}

fn assert_repository_lifecycle(observe_background_noop: bool) {
    let fixture = process_support::private_process_tempdir("rl-repo-");
    let repository_root = fixture.path().join("repository");
    write_repository(&repository_root, 1);

    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let daemon_binary = build_structural_daemon(&fixture.path().join("binaries"));
    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(&state_dir, &runtime_dir);

    let first = index_repository(&mut mcp, "index-first", &repository_root);
    let repository_id = required_text(
        &first,
        &["result", "structuredContent", "data", "repository_id"],
    );
    let first_operation = required_text(
        &first,
        &["result", "structuredContent", "data", "operation_id"],
    );
    let first_generation = required_text(
        &first,
        &[
            "result",
            "structuredContent",
            "data",
            "published_generation",
        ],
    );
    assert_eq!(
        first["result"]["structuredContent"]["data"]["state"],
        "published"
    );

    let background_operation = observe_background_noop
        .then(|| wait_for_background_noop(&mut mcp, &repository_id, &first_generation));

    write_repository(&repository_root, 2);
    let second = index_repository(&mut mcp, "index-second", &repository_root);
    let second_operation = required_text(
        &second,
        &["result", "structuredContent", "data", "operation_id"],
    );
    let second_generation = required_text(
        &second,
        &[
            "result",
            "structuredContent",
            "data",
            "published_generation",
        ],
    );
    assert_eq!(
        second["result"]["structuredContent"]["data"]["state"],
        "published"
    );
    assert_ne!(first_operation, second_operation);
    assert_ne!(first_generation, second_generation);
    assert_eq!(
        second["result"]["structuredContent"]["data"]["accepted_plan"]["parent_generation"],
        first_generation
    );

    let retained = mcp.call(
        "status-retained",
        "repo.status",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": first_generation,
            "coverage_detail": "language",
            "include_operations": true,
            "require_freshness": "none",
            "response_profile": "compact"
        }),
    );
    assert_success(&retained, "repo.status");
    let structured = &retained["result"]["structuredContent"];
    assert_eq!(structured["generation"]["generation_id"], first_generation);
    assert_eq!(
        structured["generation"]["structural_freshness"],
        "superseded"
    );
    assert_eq!(structured["data"]["requested_generation"], first_generation);
    assert_eq!(structured["data"]["resolved_generation"], first_generation);
    assert_eq!(
        structured["data"]["active_generation"]["generation_id"],
        second_generation
    );
    assert_eq!(structured["data"]["publication_state"], "retained");
    assert_eq!(
        structured["data"]["coverage"]["languages"][0]["language"],
        "rust"
    );
    assert_eq!(structured["warnings"][0]["code"], "stale_generation");
    assert!(
        structured["usage"]["json_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0)
    );
    assert!(
        structured["usage"]["estimated_tokens"]
            .as_u64()
            .is_some_and(|tokens| tokens > 0)
    );
    assert!(structured["usage"]["wall_time_ms"].is_u64());

    let operations = structured["data"]["operations"]
        .as_array()
        .expect("repo.status returns requested operation details");
    // Watcher work may be active in this snapshot, so the action must agree
    // with the returned operation history rather than an earlier receipt.
    let inspect_operation = operations.iter().any(|operation| {
        matches!(
            operation["state"].as_str(),
            Some("queued" | "running" | "failed")
        )
    });
    assert_eq!(
        structured["data"]["recommended_actions"],
        if inspect_operation {
            json!(["index repository", "inspect operation"])
        } else {
            json!(["index repository"])
        }
    );
    // Watcher work can begin after publication; availability must reflect
    // the operation snapshot rather than the preceding index receipt.
    let has_active_operation =
        operations
            .iter()
            .any(|operation| match operation["state"].as_str() {
                Some("queued" | "running" | "waiting_for_context") => true,
                Some("published" | "failed" | "cancelled") => false,
                state => panic!("unexpected repository operation state: {state:?}"),
            });
    assert_eq!(
        structured["data"]["repository_state"],
        if has_active_operation {
            "indexing"
        } else {
            "ready"
        }
    );
    if let Some(background_operation) = background_operation {
        let background = operations
            .iter()
            .find(|operation| operation["operation_id"] == background_operation)
            .expect("observed background operation remains in history");
        assert_eq!(background["owned_by_session"], false);
        assert_eq!(background["state"], "published");
    }
    let mut operation_ids = BTreeSet::new();
    for operation in operations {
        let operation_id = operation["operation_id"]
            .as_str()
            .expect("history operation has an identity");
        assert!(
            operation_ids.insert(operation_id),
            "history duplicates an operation"
        );
        assert_eq!(operation["kind"], "repository_index");
        assert!(operation["owned_by_session"].is_boolean());
    }
    // Repository history also contains watcher work. The two caller receipts
    // must remain exact and ordered within this MCP session's operations.
    let session_operations: Vec<_> = operations
        .iter()
        .filter(|operation| operation["owned_by_session"] == true)
        .collect();
    assert_eq!(session_operations.len(), 2);
    assert_eq!(session_operations[0]["operation_id"], second_operation);
    assert_eq!(session_operations[0]["state"], "published");
    assert_eq!(session_operations[1]["operation_id"], first_operation);
    assert_eq!(session_operations[1]["state"], "published");

    let stale = mcp.call(
        "status-stale",
        "repo.status",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": first_generation,
            "require_freshness": "structural"
        }),
    );
    assert_public_error(&stale, "STALE_GENERATION");
    let stale_error = &stale["result"]["structuredContent"]["error"];
    assert_eq!(stale_error["generation"], first_generation);
    assert_eq!(
        stale_error["next_actions"],
        json!([{"action": "rebuild_repository"}])
    );

    // These controls are capability-preflight rejections. Stopping the daemon
    // first proves neither request attempts the client port or transport.
    daemon.finish();
    let unsupported_profile = mcp.call(
        "status-standard",
        "repo.status",
        json!({
            "repository": {"repository_id": repository_id},
            "response_profile": "standard"
        }),
    );
    assert_public_error(&unsupported_profile, "UNSUPPORTED_CAPABILITY");
    let unsupported_budget = mcp.call(
        "status-budget",
        "repo.status",
        json!({
            "repository": {"repository_id": repository_id},
            "budget": {"max_tokens": 500}
        }),
    );
    assert_public_error(&unsupported_budget, "UNSUPPORTED_CAPABILITY");

    mcp.finish();
}

fn wait_for_background_noop(mcp: &mut McpProcess, repository_id: &str, generation: &str) -> String {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        let status = mcp.call(
            "observe-background-noop",
            "repo.status",
            json!({"repository": {"repository_id": repository_id}, "include_operations": true}),
        );
        assert_success(&status, "repo.status");
        for operation in status["result"]["structuredContent"]["data"]["operations"]
            .as_array()
            .expect("repository operations are listed")
        {
            if operation["owned_by_session"] != false || operation["state"] != "published" {
                continue;
            }
            let operation_id = operation["operation_id"]
                .as_str()
                .expect("background operation has an identity");
            let detail =
                process_support::retry_transient_busy("background-noop-evidence", |attempt_id| {
                    mcp.call(
                        attempt_id,
                        "operation.status",
                        json!({"operation_id": operation_id}),
                    )
                });
            assert_success(&detail, "operation.status");
            let data = &detail["result"]["structuredContent"]["data"];
            assert_eq!(data["published_generation"], generation);
            assert_retained_generation(data["incremental"].clone(), &detail);
            return operation_id.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "background no-op was not observed"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn repository_status_distinguishes_empty_missing_metadata_and_unavailable_results() {
    let fixture = process_support::private_process_tempdir("rl-repo-");
    let repository_root = fixture.path().join("empty-repository");
    fs::create_dir_all(repository_root.join("src"))
        .expect("empty repository source directory is created");
    fs::write(
        repository_root.join("Cargo.toml"),
        "[package]\nname = \"empty_repository_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("empty repository manifest is written");
    fs::write(repository_root.join("src").join("lib.rs"), [])
        .expect("empty repository source is written");

    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let daemon_binary = build_structural_daemon(&fixture.path().join("binaries"));
    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(&state_dir, &runtime_dir);

    let indexed = index_repository(&mut mcp, "index-empty", &repository_root);
    let repository_id = required_text(
        &indexed,
        &["result", "structuredContent", "data", "repository_id"],
    );
    assert_ne!(repository_id, UNINDEXED_REPOSITORY);

    // Coverage is immutable for the receipt, but freshness is relative to the
    // active generation in the same response after background refinement.
    let assert_structural_generation = |status: &Value, generation: &str| {
        assert_eq!(status["generation"]["generation_id"], generation);
        assert_eq!(status["data"]["requested_generation"], generation);
        assert_eq!(status["data"]["resolved_generation"], generation);
        let active_generation = status["data"]["active_generation"]["generation_id"]
            .as_str()
            .expect("indexed repository status has an active generation");
        let (structural_freshness, semantic_freshness, publication_state) =
            if active_generation == generation {
                ("current", "stale", "published")
            } else {
                ("superseded", "superseded", "retained")
            };
        assert_eq!(
            status["generation"]["structural_freshness"],
            structural_freshness
        );
        assert_eq!(
            status["generation"]["semantic_freshness"],
            semantic_freshness
        );
        assert_eq!(status["data"]["publication_state"], publication_state);
    };
    let empty_generation = published_generation(&indexed);
    let empty = wait_for_ready_repository_status(
        &mut mcp,
        "status-empty",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": empty_generation,
            "coverage_detail": "language",
            "include_operations": true
        }),
    );
    assert_success(&empty, "repo.status");
    let empty_status = &empty["result"]["structuredContent"];
    assert_eq!(empty_status["data"]["repository_state"], "ready");
    assert_eq!(
        empty_status["data"]["coverage"]["languages"][0]["language"],
        "rust"
    );
    assert_eq!(
        empty_status["data"]["coverage"]["languages"][0]["files_indexed"],
        1
    );
    assert_structural_generation(empty_status, &empty_generation);
    assert_eq!(
        empty_status["data"]["recommended_actions"],
        json!(["index repository"])
    );
    assert_eq!(empty_status["warnings"][0]["code"], "stale_generation");

    let missing = mcp.call(
        "status-not-indexed",
        "repo.status",
        json!({
            "repository": {"repository_id": UNINDEXED_REPOSITORY}
        }),
    );
    assert_public_error(&missing, "NOT_FOUND");
    assert_eq!(
        missing["result"]["structuredContent"]["error"]["message"],
        "repository was not found"
    );

    fs::remove_file(repository_root.join("src").join("lib.rs"))
        .expect("indexed source is removed before the metadata-only update");
    let metadata_index = index_repository(&mut mcp, "index-metadata", &repository_root);
    let metadata_content = &metadata_index["result"]["structuredContent"];
    assert_eq!(metadata_content["data"]["state"], "published");
    assert!(
        !metadata_content["data"]["diagnostics"]
            .as_array()
            .expect("metadata-only indexing returns diagnostics")
            .iter()
            .any(|diagnostic| diagnostic["code"] == "unsupported-language")
    );
    let successor_generation = required_text(
        &metadata_index,
        &[
            "result",
            "structuredContent",
            "data",
            "published_generation",
        ],
    );

    let metadata = wait_for_ready_repository_status(
        &mut mcp,
        "status-metadata",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": successor_generation,
            "coverage_detail": "language",
            "include_operations": true
        }),
    );
    assert_success(&metadata, "repo.status");
    let metadata_status = &metadata["result"]["structuredContent"];
    assert_eq!(metadata_status["data"]["repository_state"], "ready");
    let toml = metadata_status["data"]["coverage"]["languages"]
        .as_array()
        .expect("metadata coverage is reported")
        .iter()
        .find(|language| language["language"] == "toml")
        .expect("the retained manifest has TOML coverage");
    assert_eq!(toml["files_indexed"], 1);
    assert_eq!(toml["files_skipped"], 0);
    assert_structural_generation(metadata_status, &successor_generation);
    let operations = metadata_status["data"]["operations"]
        .as_array()
        .expect("metadata status includes operation history");
    let metadata_operation = operations
        .iter()
        .find(|operation| operation["operation_id"] == metadata_content["data"]["operation_id"])
        .expect("metadata status retains the exact indexing operation");
    assert_eq!(metadata_operation["state"], "published", "{metadata:#}");
    assert!(
        operations.iter().all(|operation| matches!(
            operation["state"].as_str(),
            Some("published" | "failed" | "cancelled")
        )),
        "ready metadata status contains a nonterminal operation: {metadata:#}"
    );

    // A ready generation can retain failed watcher or semantic operations.
    // Recommendations must describe the history in this same response.
    let expected_actions = if operations
        .iter()
        .any(|operation| operation["state"] == "failed")
    {
        json!(["index repository", "inspect operation"])
    } else {
        json!(["index repository"])
    };
    assert_eq!(
        metadata_status["data"]["recommended_actions"], expected_actions,
        "metadata recommendations disagree with operation history: {metadata:#}"
    );
    assert_eq!(metadata_status["warnings"][0]["code"], "stale_generation");

    let retained = mcp.call(
        "status-retained-empty",
        "repo.status",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": empty_generation,
            "coverage_detail": "language"
        }),
    );
    assert_success(&retained, "repo.status");
    let retained_status = &retained["result"]["structuredContent"];
    assert_ne!(
        retained_status["data"]["active_generation"]["generation_id"],
        empty_generation
    );
    assert_structural_generation(retained_status, &empty_generation);
    assert_eq!(
        retained_status["data"]["coverage"],
        empty_status["data"]["coverage"]
    );
    assert_eq!(retained_status["warnings"][0]["code"], "stale_generation");

    mcp.finish();
    daemon.finish();

    let unavailable_state = fixture.path().join("unavailable-state");
    let unavailable_runtime = fixture.path().join("unavailable-runtime");
    let mut unavailable =
        McpProcess::spawn_transport_only(&unavailable_state, &unavailable_runtime);
    let response = unavailable.call(
        "status-unavailable",
        "repo.status",
        json!({
            "repository": {"repository_id": UNINDEXED_REPOSITORY}
        }),
    );
    assert_eq!(response["error"]["code"], -32_603);
    assert_eq!(response["error"]["message"], "tool transport failed");
    unavailable.finish();
}

fn write_repository(root: &Path, value: u32) {
    fs::create_dir_all(root.join("src")).expect("fixture source directory is created");
    let manifest = root.join("Cargo.toml");
    if !manifest.exists() {
        fs::write(
            manifest,
            "[package]\nname = \"repository_lifecycle_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("fixture manifest is written");
    }
    fs::write(
        root.join("src").join("lib.rs"),
        format!("pub fn answer() -> u32 {{ {value} }}\n"),
    )
    .expect("fixture source is written");
}

fn index_repository(mcp: &mut McpProcess, id: &str, root: &Path) -> Value {
    let arguments = json!({
        "root": root,
        "mode": "structural",
        "detached": false
    });
    let response = process_support::retry_transient_busy(id, |attempt_id| {
        mcp.call(attempt_id, "repo.index", arguments.clone())
    });
    assert_success(&response, "repo.index");
    response
}

fn wait_for_ready_repository_status(mcp: &mut McpProcess, id: &str, arguments: Value) -> Value {
    let deadline = Instant::now()
        .checked_add(STARTUP_TIMEOUT)
        .expect("bounded repository readiness deadline is representable");
    for attempt in 1_u16.. {
        let response = mcp.call(
            &format!("{id}-attempt-{attempt}"),
            "repo.status",
            arguments.clone(),
        );
        assert_success(&response, "repo.status");
        let data = &response["result"]["structuredContent"]["data"];
        match data["repository_state"].as_str() {
            Some("ready") => return response,
            Some("indexing") => {
                // A watcher operation may begin after the explicit index publishes.
                // The transient state must still agree with this exact snapshot.
                let operations = data["operations"]
                    .as_array()
                    .expect("readiness requests include operation details");
                assert!(
                    operations.iter().any(|operation| matches!(
                        operation["state"].as_str(),
                        Some("queued" | "running" | "waiting_for_context")
                    )),
                    "indexing state has no active operation: {response:#}"
                );
            }
            state => panic!("unexpected repository readiness state {state:?}: {response:#}"),
        }
        let now = Instant::now();
        assert!(
            now < deadline,
            "repository did not become ready: {response:#}"
        );
        thread::sleep(Duration::from_millis(100).min(deadline.saturating_duration_since(now)));
    }
    unreachable!("bounded repository readiness loop returns or panics")
}

fn wait_for_active_generation(mcp: &mut McpProcess, repository_id: &str, generation: &str) {
    let deadline = Instant::now()
        .checked_add(STARTUP_TIMEOUT)
        .expect("bounded recovery deadline is representable");
    for attempt in 1_u16.. {
        let listed = mcp.call(
            &format!("restart-list-attempt-{attempt}"),
            "repo.list",
            json!({}),
        );
        assert_success(&listed, "repo.list");
        let repositories = listed["result"]["structuredContent"]["data"]["repositories"]
            .as_array()
            .expect("repo.list returns a repository array");
        let repository = repositories
            .iter()
            .find(|repository| repository["repository_id"] == repository_id)
            .unwrap_or_else(|| {
                panic!("repo.list omitted restored repository {repository_id}: {listed:#}")
            });
        match repository["active_generation"].as_str() {
            Some(active) if active == generation => return,
            Some(active) => {
                panic!(
                    "repo.list restored unexpected generation {active} for {repository_id}: \
                     {listed:#}"
                )
            }
            None if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(100));
            }
            None => panic!(
                "repo.list did not restore generation {generation} for {repository_id}: {listed:#}"
            ),
        }
    }
    unreachable!("bounded recovery loop returns or panics")
}

fn published_generation(response: &Value) -> String {
    required_text(
        response,
        &[
            "result",
            "structuredContent",
            "data",
            "published_generation",
        ],
    )
}

fn operation_status(mcp: &mut McpProcess, id: &str, indexed: &Value) -> Value {
    let operation_id = required_text(
        indexed,
        &["result", "structuredContent", "data", "operation_id"],
    );
    let response = mcp.call(
        id,
        "operation.status",
        json!({"operation_id": operation_id}),
    );
    assert_success(&response, "operation.status");
    response
}

fn operation_incremental_evidence(mcp: &mut McpProcess, id: &str, indexed: &Value) -> Value {
    let status = operation_status(mcp, id, indexed);
    status["result"]["structuredContent"]["data"]["incremental"].clone()
}

fn operation_resources(mcp: &mut McpProcess, id: &str, indexed: &Value) -> Value {
    let status = operation_status(mcp, id, indexed);
    status["result"]["structuredContent"]["data"]["operation"]["resources"].clone()
}

fn assert_single_file_rebuild(evidence: Value) {
    assert_eq!(evidence["build_strategy"], "dependency_directed");
    assert_eq!(evidence["changed_files"], 1);
    assert_eq!(evidence["rebuilt_files"], 1);
    assert!(
        evidence["changed_inputs"]
            .as_u64()
            .is_some_and(|inputs| inputs > 0)
    );
    assert!(
        evidence["rebuilt_facts"]
            .as_u64()
            .is_some_and(|facts| facts > 0)
    );
}

#[track_caller]
fn assert_retained_generation(evidence: Value, indexed: &Value) {
    assert_eq!(
        evidence["build_strategy"], "retained_generation",
        "unexpected retaining evidence: {evidence:#}; indexing receipt: {indexed:#}"
    );
    assert_eq!(evidence["changed_inputs"], 0);
    assert_eq!(evidence["changed_files"], 0);
    assert_eq!(evidence["invalidated_units"], 0);
    assert_eq!(evidence["rebuilt_files"], 0);
    assert_eq!(evidence["rebuilt_facts"], 0);
    assert_eq!(
        evidence["invalidation_trace"],
        json!({"version": "1.0", "entries": [], "total_entries": 0, "complete": true})
    );
    assert!(
        evidence["reused_files"]
            .as_u64()
            .is_some_and(|files| files > 0)
    );
    assert!(
        evidence["reused_facts"]
            .as_u64()
            .is_some_and(|facts| facts > 0)
    );
}

fn required_text(response: &Value, path: &[&str]) -> String {
    path.iter()
        .fold(response, |value, segment| &value[*segment])
        .as_str()
        .unwrap_or_else(|| panic!("response is missing string at {path:?}: {response:#}"))
        .to_owned()
}

fn assert_success(response: &Value, tool: &str) {
    assert_ne!(
        response["result"]["isError"], true,
        "{tool} returned a public error: {response:#}"
    );
    assert!(
        response["result"]["structuredContent"].is_object(),
        "{tool} did not return structured content: {response:#}"
    );
}

fn assert_public_error(response: &Value, expected: &str) {
    assert_eq!(
        response["result"]["structuredContent"]["error"]["code"], expected,
        "unexpected process error: {response:#}"
    );
}

fn build_structural_daemon(binary_dir: &Path) -> PathBuf {
    let mcp_binary = PathBuf::from(env!("CARGO_BIN_EXE_rootlight-mcp"));
    let profile_dir = mcp_binary
        .parent()
        .expect("MCP binary has a profile directory");
    let target_dir = profile_dir
        .parent()
        .expect("profile directory belongs to a Cargo target directory");
    let daemon = profile_dir.join(format!("rootlight-daemon{}", std::env::consts::EXE_SUFFIX));
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(&workspace)
        .args([
            OsStr::new("build"),
            OsStr::new("--locked"),
            OsStr::new("--offline"),
            OsStr::new("-p"),
            OsStr::new("rootlight-daemon"),
            OsStr::new("--bin"),
            OsStr::new("rootlight-daemon"),
            OsStr::new("--no-default-features"),
            OsStr::new("--target-dir"),
        ])
        .arg(target_dir)
        .arg("--profile")
        .arg(process_support::cargo_profile_for_binary(&mcp_binary))
        .output()
        .expect("default daemon build starts");
    assert!(
        output.status.success(),
        "default daemon build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(daemon.is_file(), "daemon build did not produce {daemon:?}");
    // Auto watcher work must use the same provider mode as Structural requests.
    // A sibling adapter host would enable independent semantic refinement.
    fs::create_dir(binary_dir).expect("private structural binary directory is created");
    let isolated = binary_dir.join(format!("rootlight-daemon{}", std::env::consts::EXE_SUFFIX));
    let copied = fs::copy(&daemon, &isolated).expect("compiled structural daemon is copied");
    assert_eq!(
        copied,
        fs::metadata(&daemon)
            .expect("compiled daemon metadata is readable")
            .len(),
        "the complete compiled daemon is copied"
    );
    assert!(
        !binary_dir
            .join(format!(
                "rootlight-adapter-host{}",
                std::env::consts::EXE_SUFFIX
            ))
            .exists(),
        "structural fixtures must not discover an adapter host"
    );
    isolated
}

struct DaemonProcess {
    child: Option<Child>,
    input: Option<ChildStdin>,
}

impl DaemonProcess {
    fn spawn(binary: &Path, state_dir: &Path, runtime_dir: &Path) -> Self {
        let mut child = Command::new(binary)
            .arg("--supervised-stdio")
            .env("ROOTLIGHT_STATE_DIR", state_dir)
            .env("ROOTLIGHT_RUNTIME_DIR", runtime_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("isolated daemon process starts");
        let input = child.stdin.take().expect("daemon stdin is piped");
        Self {
            child: Some(child),
            input: Some(input),
        }
    }

    fn wait_until_ready(&mut self, runtime_dir: &Path) {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let discovery = runtime_dir.join("daemon.json");
        while Instant::now() < deadline {
            if discovery.is_file() {
                return;
            }
            if self
                .child
                .as_mut()
                .expect("daemon child is retained")
                .try_wait()
                .expect("daemon status is readable")
                .is_some()
            {
                let mut stderr = String::new();
                self.child
                    .as_mut()
                    .expect("daemon child is retained")
                    .stderr
                    .take()
                    .expect("daemon stderr is piped")
                    .read_to_string(&mut stderr)
                    .expect("daemon stderr is readable");
                panic!("daemon exited before publishing discovery: {stderr}");
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!("daemon did not publish discovery within the startup bound");
    }

    fn finish(&mut self) {
        self.input.take();
        let status = wait_for_exit(
            self.child.as_mut().expect("daemon child is retained"),
            SHUTDOWN_TIMEOUT,
        );
        let mut stderr = String::new();
        self.child
            .as_mut()
            .expect("daemon child is retained")
            .stderr
            .take()
            .expect("daemon stderr is piped")
            .read_to_string(&mut stderr)
            .expect("daemon stderr is readable");
        assert!(
            status.success(),
            "daemon process exits successfully: {stderr}"
        );
        self.child.take();
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        self.input.take();
        terminate(&mut self.child);
    }
}

struct McpProcess {
    child: Option<Child>,
    input: Option<ChildStdin>,
    responses: Receiver<String>,
    reader: Option<JoinHandle<()>>,
}

impl McpProcess {
    fn spawn(state_dir: &Path, runtime_dir: &Path) -> Self {
        Self::spawn_with_mode(state_dir, runtime_dir, false)
    }

    fn spawn_transport_only(state_dir: &Path, runtime_dir: &Path) -> Self {
        Self::spawn_with_mode(state_dir, runtime_dir, true)
    }

    fn spawn_with_mode(state_dir: &Path, runtime_dir: &Path, transport_only: bool) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rootlight-mcp"));
        if transport_only {
            command.arg("--transport-only");
        }
        let mut child = command
            .current_dir(
                state_dir
                    .parent()
                    .expect("fixture state directory has a launch root"),
            )
            .env("ROOTLIGHT_STATE_DIR", state_dir)
            .env("ROOTLIGHT_RUNTIME_DIR", runtime_dir)
            .env("ROOTLIGHT_MCP_PROFILE", "developer")
            .env("ROOTLIGHT_MCP_PROFILE_CEILING", "developer")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("MCP fixture process starts");
        let output = child.stdout.take().expect("MCP stdout is piped");
        let (responses_tx, responses) = mpsc::sync_channel(16);
        let reader = thread::spawn(move || {
            let output = std::io::BufReader::new(output);
            for line in std::io::BufRead::lines(output) {
                let Ok(line) = line else {
                    return;
                };
                if responses_tx.send(line).is_err() {
                    return;
                }
            }
        });
        let mut process = Self {
            input: child.stdin.take(),
            child: Some(child),
            responses,
            reader: Some(reader),
        };
        process.write(&json!({
            "jsonrpc": "2.0",
            "id": "initialize",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "repository-lifecycle-process", "version": "1.0"},
                "initializationOptions": {"rootlight_exposure_profile": "developer"}
            }
        }));
        assert_eq!(process.read()["id"], "initialize");
        process.write(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }));
        process
    }

    fn call(&mut self, id: &str, tool: &str, arguments: Value) -> Value {
        self.write(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        }));
        let response = self.read();
        assert_eq!(response["id"], id);
        response
    }

    fn write(&mut self, message: &Value) {
        let input = self.input.as_mut().expect("MCP stdin is retained");
        serde_json::to_writer(&mut *input, message).expect("MCP request serializes");
        input.write_all(b"\n").expect("MCP request terminates");
        input.flush().expect("MCP request flushes");
    }

    fn read(&self) -> Value {
        let line = self
            .responses
            .recv_timeout(RESPONSE_TIMEOUT)
            .expect("MCP response arrives within the bound");
        serde_json::from_str(&line).expect("MCP response is valid JSON")
    }

    fn finish(&mut self) {
        self.input.take();
        let child = self.child.as_mut().expect("MCP child is retained");
        let status = wait_for_exit(child, SHUTDOWN_TIMEOUT);
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .expect("MCP stderr is piped")
            .read_to_string(&mut stderr)
            .expect("MCP stderr reads");
        assert!(status.success(), "MCP process exits successfully: {stderr}");
        assert!(stderr.is_empty(), "MCP process wrote stderr: {stderr}");
        self.child.take();
        self.reader
            .take()
            .expect("MCP reader is retained")
            .join()
            .expect("MCP reader thread joins");
    }
}

impl Drop for McpProcess {
    fn drop(&mut self) {
        self.input.take();
        terminate(&mut self.child);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("child status is readable") {
            return status;
        }
        thread::sleep(Duration::from_millis(25));
    }
    child.kill().expect("timed-out child is terminated");
    child.wait().expect("terminated child is reaped")
}

fn terminate(child: &mut Option<Child>) {
    if let Some(mut child) = child.take() {
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
}
