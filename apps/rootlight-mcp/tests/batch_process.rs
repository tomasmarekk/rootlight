//! Production-process evidence for the public `query.batch` adapter registry.

mod process_support;

use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Mutex, MutexGuard, OnceLock},
    thread,
    time::{Duration, Instant},
};

use rootlight_ids::{RepositoryId, SymbolId};
use rootlight_mcp_contract::{batch::BATCH_TOOL_REGISTRY, context::BatchTool};
use serde_json::{Value, json};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
// Deep fixture indexing can outlive one RPC deadline on contended CI runners;
// the durable operation remains the authoritative completion boundary.
const PUBLICATION_TIMEOUT: Duration = Duration::from_secs(2 * 60);
// The suite runs several full process trees concurrently. This bound still
// catches shutdown deadlocks without conflating runner contention with failure.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
const SUPERVISED_SHUTDOWN_COMMAND: &[u8] = b"shutdown\n";

#[test]
fn every_advertised_batch_subtool_reaches_its_production_adapter() {
    let _guard = process_test_guard();
    let fixture = process_fixture();
    let repository_root = fixture.path().join("repository");
    fs::create_dir_all(repository_root.join("src")).expect("fixture source directory is created");
    fs::write(
        repository_root.join("Cargo.toml"),
        "[package]\nname = \"batch_process_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("fixture manifest is written");
    fs::write(
        repository_root.join("src").join("lib.rs"),
        "pub fn batch_process_fixture() -> usize { 12 }\n",
    )
    .expect("fixture source is written");

    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let daemon_binary = ensure_daemon_binary();
    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(false, &state_dir, &runtime_dir, "developer");

    let index = index_repository_retrying_busy(&mut mcp, "index", &repository_root);
    assert_success(&index, "repo.index");
    let repository_id = index["result"]["structuredContent"]["data"]["repository_id"]
        .as_str()
        .expect("repo.index returns a repository identity")
        .to_owned();
    let operation_id = index["result"]["structuredContent"]["data"]["operation_id"]
        .as_str()
        .expect("repo.index returns an operation identity")
        .to_owned();
    wait_for_publication(&mut mcp, &index, &operation_id);

    let locate = mcp.call(
        "locate-fixture",
        "code.locate",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": "active",
            "query": "batch_process_fixture",
            "search_modes": ["exact"]
        }),
    );
    assert_success(&locate, "code.locate");
    let matched = &locate["result"]["structuredContent"]["data"]["matches"][0];
    let symbol = matched["symbol_id"].clone();
    assert!(
        symbol.is_string(),
        "fixture locate returns a symbol identity"
    );
    let source_ref = matched["source_ref"].clone();
    assert!(
        source_ref.is_object(),
        "fixture locate returns a generation-pinned source reference"
    );
    let dependent = mcp.call(
        "dependent-binding",
        "query.batch",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": "active",
            "operations": [
                {
                    "id": "find",
                    "tool": "code.locate",
                    "arguments": {
                        "query": "batch_process_fixture",
                        "search_modes": ["exact"]
                    }
                },
                {
                    "id": "explain",
                    "tool": "symbol.explain",
                    "depends_on": ["find"],
                    "arguments": {
                        "symbol_ids": [{
                            "$from": "find",
                            "source": "symbol_id",
                            "index": 0
                        }]
                    }
                }
            ],
            "failure_policy": "continue_independent"
        }),
    );
    assert_success(&dependent, "dependent query.batch");
    let dependent_results = dependent["result"]["structuredContent"]["data"]["operation_results"]
        .as_array()
        .expect("dependent query.batch returns operation results");
    assert_eq!(dependent_results.len(), 2);
    assert_eq!(dependent_results[0]["status"], "ok");
    assert_eq!(dependent_results[1]["status"], "ok");

    for (request_id, query, index) in [
        ("missing-binding", "absent_batch_process_symbol", 0),
        ("out-of-range-binding", "batch_process_fixture", 15),
    ] {
        let response = mcp.call(
            request_id,
            "query.batch",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": "active",
                "operations": [
                    {
                        "id": "find",
                        "tool": "code.locate",
                        "arguments": {
                            "query": query,
                            "search_modes": ["exact"]
                        }
                    },
                    {
                        "id": "explain",
                        "tool": "symbol.explain",
                        "depends_on": ["find"],
                        "arguments": {
                            "symbol_ids": [{
                                "$from": "find",
                                "source": "symbol_id",
                                "index": index
                            }]
                        }
                    }
                ],
                "failure_policy": "continue_independent"
            }),
        );
        assert_success(&response, "invalid dependent query.batch");
        let results = response["result"]["structuredContent"]["data"]["operation_results"]
            .as_array()
            .expect("invalid dependent query.batch returns operation results");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["status"], "ok");
        assert_eq!(results[1]["status"], "error");
        assert_eq!(results[1]["error"]["code"], "BINDING_INVALID");
    }

    assert_eq!(BATCH_TOOL_REGISTRY.len(), BatchTool::ALL.len());
    let mut failures = Vec::new();
    for (index, descriptor) in BATCH_TOOL_REGISTRY.iter().enumerate() {
        let response = mcp.call(
            &format!("batch-adapter-{index}"),
            "query.batch",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": "active",
                "budget": {"max_tokens": 16000},
                "operations": [{
                    "id": format!("adapter_{index}"),
                    "tool": descriptor.batch_tool.name(),
                    "arguments": dispatch_arguments(
                        descriptor.batch_tool,
                        &symbol,
                        &source_ref
                    )
                }],
                "failure_policy": "continue_independent"
            }),
        );
        if response["result"]["isError"] == true {
            failures.push(format!(
                "{}: top-level {}",
                descriptor.batch_tool.name(),
                response["result"]["structuredContent"]["error"]["code"]
            ));
            continue;
        }
        let Some(results) =
            response["result"]["structuredContent"]["data"]["operation_results"].as_array()
        else {
            failures.push(format!(
                "{}: malformed top-level response ({response})",
                descriptor.batch_tool.name()
            ));
            continue;
        };
        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result["id"], format!("adapter_{index}"));
        assert_eq!(result["tool"], descriptor.batch_tool.name());
        if result["status"] != "ok" {
            failures.push(format!(
                "{}: operation {} ({result})",
                descriptor.batch_tool.name(),
                result["error"]["code"]
            ));
            continue;
        }
        assert!(result["data"].is_object());
    }
    if failures.is_empty() {
        assert_process_profile_semantics(&mut mcp, &repository_id);
    }

    mcp.finish();
    daemon.finish();
    assert!(
        failures.is_empty(),
        "production batch adapters did not complete successfully: {failures:#?}"
    );
}

#[test]
fn positive_retrievals_match_standalone_semantics_in_production_processes() {
    let _guard = process_test_guard();
    let fixture = process_fixture();
    let repository_root = fixture.path().join("repository");
    fs::create_dir_all(repository_root.join("src")).expect("fixture source directory is created");
    fs::write(
        repository_root.join("Cargo.toml"),
        "[package]\nname = \"batch_parity_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("fixture manifest is written");
    fs::write(
        repository_root.join("src").join("lib.rs"),
        "pub fn batch_parity_fixture() -> usize { 12 }\n",
    )
    .expect("fixture source is written");

    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let daemon_binary = ensure_daemon_binary();
    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(false, &state_dir, &runtime_dir, "developer");

    let index = index_repository_retrying_busy(&mut mcp, "parity-index", &repository_root);
    assert_success(&index, "repo.index");
    let repository_id = index["result"]["structuredContent"]["data"]["repository_id"]
        .as_str()
        .expect("repo.index returns a repository identity")
        .to_owned();
    let operation_id = index["result"]["structuredContent"]["data"]["operation_id"]
        .as_str()
        .expect("repo.index returns an operation identity")
        .to_owned();
    wait_for_publication(&mut mcp, &index, &operation_id);

    let locate_arguments = json!({
        "repository": {"repository_id": repository_id},
        "generation": "active",
        "query": "batch_parity_fixture",
        "search_modes": ["exact"]
    });
    let standalone_locate = mcp.call("standalone-locate", "code.locate", locate_arguments.clone());
    assert_success(&standalone_locate, "code.locate");
    let symbol =
        standalone_locate["result"]["structuredContent"]["data"]["matches"][0]["symbol_id"].clone();
    let batch_locate = mcp.call(
        "batch-locate",
        "query.batch",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": "active",
            "operations": [{
                "id": "locate",
                "tool": "code.locate",
                "arguments": {
                    "query": "batch_parity_fixture",
                    "search_modes": ["exact"]
                }
            }]
        }),
    );
    assert_standalone_batch_parity(&standalone_locate, &batch_locate, "code.locate");

    let standalone_explain = mcp.call(
        "standalone-explain",
        "symbol.explain",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": "active",
            "symbol_ids": [symbol.clone()]
        }),
    );
    assert_success(&standalone_explain, "symbol.explain");
    let batch_explain = mcp.call(
        "batch-explain",
        "query.batch",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": "active",
            "operations": [{
                "id": "explain",
                "tool": "symbol.explain",
                "arguments": {"symbol_ids": [symbol]}
            }]
        }),
    );
    assert_standalone_batch_parity(&standalone_explain, &batch_explain, "symbol.explain");

    mcp.finish();
    daemon.finish();
}

#[test]
fn process_preflight_rejects_non_subtools_and_profile_hidden_members() {
    let _guard = process_test_guard();
    let fixture = process_fixture();
    let mut developer = McpProcess::spawn(
        true,
        &fixture.path().join("state-developer"),
        &fixture.path().join("runtime-developer"),
        "developer",
    );
    for forbidden in [
        "query.batch",
        "repo.index",
        "repo.list",
        "repo.status",
        "operation.status",
        "history.compare",
        "query.advanced",
    ] {
        let response = developer.call(
            &format!("forbidden-{forbidden}"),
            "query.batch",
            json!({
                "repository": {"repository_id": RepositoryId::from_bytes([3; 16])},
                "operations": [{
                    "id": "forbidden",
                    "tool": forbidden,
                    "arguments": {}
                }]
            }),
        );
        assert_public_error(&response, "INVALID_ARGUMENT");
    }
    let mut excessive_depth = Vec::new();
    for index in 0..10 {
        let mut operation = json!({
            "id": format!("depth_{index}"),
            "tool": "code.locate",
            "arguments": {"query": "fixture"}
        });
        if index > 0 {
            operation["depends_on"] = json!([format!("depth_{}", index - 1)]);
        }
        excessive_depth.push(operation);
    }
    let oversized = (0..17)
        .map(|index| {
            json!({
                "id": format!("oversized_{index}"),
                "tool": "code.locate",
                "arguments": {"query": "fixture"}
            })
        })
        .collect::<Vec<_>>();
    let mut excessive_fan_in = (0..9)
        .map(|index| {
            json!({
                "id": format!("source_{index}"),
                "tool": "code.locate",
                "arguments": {"query": "fixture"}
            })
        })
        .collect::<Vec<_>>();
    excessive_fan_in.push(json!({
        "id": "dependent",
        "tool": "code.locate",
        "depends_on": (0..9).map(|index| format!("source_{index}")).collect::<Vec<_>>(),
        "arguments": {"query": "fixture"}
    }));
    for (case, operations, expected) in [
        ("empty", json!([]), "INVALID_ARGUMENT"),
        ("oversized", Value::Array(oversized), "INVALID_ARGUMENT"),
        (
            "invalid-id",
            json!([{
                "id": "invalid-id",
                "tool": "code.locate",
                "arguments": {"query": "fixture"}
            }]),
            "INVALID_ARGUMENT",
        ),
        (
            "duplicate-id",
            json!([
                {"id": "same", "tool": "code.locate", "arguments": {"query": "fixture"}},
                {"id": "same", "tool": "code.locate", "arguments": {"query": "fixture"}}
            ]),
            "INVALID_ARGUMENT",
        ),
        (
            "unknown-dependency",
            json!([{
                "id": "dependent",
                "tool": "code.locate",
                "depends_on": ["missing"],
                "arguments": {"query": "fixture"}
            }]),
            "INVALID_ARGUMENT",
        ),
        (
            "cycle",
            json!([
                {
                    "id": "first",
                    "tool": "code.locate",
                    "depends_on": ["second"],
                    "arguments": {"query": "fixture"}
                },
                {
                    "id": "second",
                    "tool": "code.locate",
                    "depends_on": ["first"],
                    "arguments": {"query": "fixture"}
                }
            ]),
            "INVALID_ARGUMENT",
        ),
        (
            "excessive-depth",
            Value::Array(excessive_depth),
            "INVALID_ARGUMENT",
        ),
        (
            "excessive-fan-in",
            Value::Array(excessive_fan_in),
            "INVALID_ARGUMENT",
        ),
        (
            "later-static-arguments",
            json!([
                {"id": "safe", "tool": "code.locate", "arguments": {"query": "fixture"}},
                {"id": "invalid", "tool": "code.locate", "arguments": {}}
            ]),
            "INVALID_ARGUMENT",
        ),
        (
            "incompatible-binding",
            json!([
                {"id": "find", "tool": "code.locate", "arguments": {"query": "fixture"}},
                {
                    "id": "refine",
                    "tool": "code.locate",
                    "depends_on": ["find"],
                    "arguments": {
                        "query": "fixture",
                        "search_modes": {
                            "$from": "find",
                            "source": "symbol_id",
                            "index": 0
                        }
                    }
                }
            ]),
            "INVALID_ARGUMENT",
        ),
        (
            "child-profile-override",
            json!([{
                "id": "impact",
                "tool": "change.impact",
                "arguments": {
                    "change": {"symbol_ids": [SymbolId::from_bytes([7; 20])]},
                    "profile": "standard"
                }
            }]),
            "INVALID_ARGUMENT",
        ),
        (
            "unsupported-local-evidence",
            json!([{
                "id": "locate",
                "tool": "code.locate",
                "arguments": {"query": "fixture"},
                "local_budget": {"evidence_level": "full"}
            }]),
            "UNSUPPORTED_CAPABILITY",
        ),
    ] {
        let response = developer.call(
            &format!("preflight-{case}"),
            "query.batch",
            json!({
                "repository": {"repository_id": RepositoryId::from_bytes([3; 16])},
                "operations": operations
            }),
        );
        assert_public_error(&response, expected);
    }
    for (case, tool, arguments) in [
        (
            "relationships-data-flow",
            "symbol.relationships",
            json!({
                "repository": {"repository_id": RepositoryId::from_bytes([3; 16])},
                "symbol_ids": [SymbolId::from_bytes([7; 20])],
                "relations": ["data_flow"]
            }),
        ),
        (
            "flow-called-by",
            "flow.trace",
            json!({
                "repository": {"repository_id": RepositoryId::from_bytes([3; 16])},
                "from": {"symbol_id": SymbolId::from_bytes([7; 20])},
                "relations": ["called_by"]
            }),
        ),
    ] {
        let response = developer.call(case, tool, arguments);
        assert_public_error(&response, "UNSUPPORTED_CAPABILITY");
    }
    developer.finish();

    let mut scout = McpProcess::spawn(
        true,
        &fixture.path().join("state-scout"),
        &fixture.path().join("runtime-scout"),
        "scout",
    );
    let hidden = scout.call(
        "profile-hidden",
        "query.batch",
        json!({
            "repository": {"repository_id": RepositoryId::from_bytes([3; 16])},
            "operations": [{
                "id": "hidden",
                "tool": "plan.change",
                "arguments": {
                    "objective": "bug_fix",
                    "objective_text": "fixture",
                    "targets": [{"symbol_id": SymbolId::from_bytes([7; 20])}]
                }
            }]
        }),
    );
    assert_public_error(&hidden, "UNSUPPORTED_CAPABILITY");
    scout.finish();
}

#[test]
fn ordered_runtime_outcomes_match_the_public_process_golden() {
    let _guard = process_test_guard();
    let fixture = process_fixture();
    let hook_binary = build_batch_hook_mcp();
    let repository_root = fixture.path().join("repository");
    fs::create_dir_all(repository_root.join("src")).expect("fixture source directory is created");
    fs::write(
        repository_root.join("Cargo.toml"),
        "[package]\nname = \"batch_outcome_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("fixture manifest is written");
    fs::write(
        repository_root.join("src").join("lib.rs"),
        "pub fn batch_outcome_fixture() -> usize { 12 }\n",
    )
    .expect("fixture source is written");

    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let daemon_binary = ensure_daemon_binary();
    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(false, &state_dir, &runtime_dir, "developer");

    let index = index_repository_retrying_busy_with_mode(
        &mut mcp,
        "outcome-index",
        &repository_root,
        "deep",
        true,
    );
    assert_success(&index, "repo.index");
    let repository_id = index["result"]["structuredContent"]["data"]["repository_id"]
        .as_str()
        .expect("repo.index returns a repository identity")
        .to_owned();
    let operation_id = index["result"]["structuredContent"]["data"]["operation_id"]
        .as_str()
        .expect("repo.index returns an operation identity")
        .to_owned();
    wait_for_publication(&mut mcp, &index, &operation_id);
    wait_for_semantic_freshness(&mut mcp, &repository_id);

    // Both fixture files have native structural coverage. Pin that premise so
    // a missing analyzer cannot silently change the expected batch diagnostics.
    let complete = mcp.call(
        "outcome-coverage",
        "code.locate",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": "active",
            "query": "__batch_absent__",
            "search_modes": ["exact"]
        }),
    );
    assert_success(&complete, "code.locate");
    let complete = &complete["result"]["structuredContent"];
    assert_eq!(complete["coverage"]["status"], "complete");
    assert_eq!(complete["warnings"], json!([]));

    let locate = |id: &str, local_tokens: u16| {
        json!({
            "id": id,
            "tool": "code.locate",
            "arguments": {
                "query": "__batch_absent__",
                "search_modes": ["exact"]
            },
            "local_budget": {"max_tokens": local_tokens}
        })
    };
    let missing_binding = |id: &str, source: &str| {
        json!({
            "id": id,
            "tool": "plan.change",
            "depends_on": [source],
            "arguments": {
                "objective": "bug_fix",
                "objective_text": "fix the fixture",
                "targets": [{
                    "symbol_id": {
                        "$from": source,
                        "source": "symbol_id",
                        "index": 99
                    }
                }]
            }
        })
    };
    let cases = [
        (
            "mixed",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": "active",
                "operations": [
                    locate("success", 500),
                    missing_binding("failure", "success")
                ],
                "failure_policy": "continue_independent"
            }),
        ),
        (
            "all_error",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": "active",
                "operations": [locate("only_error", 100)],
                "failure_policy": "continue_independent"
            }),
        ),
        (
            "fail_fast",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": "active",
                "operations": [
                    locate("not_run", 500),
                    locate("source", 500),
                    missing_binding("failure", "source")
                ],
                "failure_policy": "fail_fast"
            }),
        ),
        (
            "resource_exhausted",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": "active",
                "operations": [
                    {
                        "id": "later",
                        "tool": "code.locate",
                        "arguments": {
                            "query": "batch_outcome_fixture",
                            "search_modes": ["exact"]
                        },
                        "local_budget": {"max_results": 1, "max_tokens": 16_000}
                    },
                    {
                        "id": "overrun",
                        "tool": "code.locate",
                        "arguments": {
                            "query": "batch_outcome_fixture",
                            "search_modes": ["exact"]
                        },
                        "local_budget": {"max_results": 1, "max_tokens": 16_000}
                    }
                ],
                "failure_policy": "continue_independent",
                "budget": {"max_results": 1, "max_tokens": 16_000}
            }),
        ),
    ];
    let mut observed = serde_json::Map::new();
    for (name, arguments) in cases {
        let response = mcp.call(&format!("outcome-{name}"), "query.batch", arguments);
        assert_success(&response, "query.batch");
        observed.insert(
            name.to_owned(),
            process_outcome_snapshot(&response, &repository_id),
        );
    }

    mcp.finish();
    let mut cancellation_mcp = McpProcess::spawn_with_binary(
        &hook_binary,
        false,
        &state_dir,
        &runtime_dir,
        "developer",
        true,
    );
    let cancelled = cancellation_mcp.call(
        "outcome-cancelled",
        "query.batch",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": "active",
            "operations": [locate("cancelled", 500)]
        }),
    );
    assert_success(&cancelled, "query.batch");
    observed.insert(
        "cancelled".to_owned(),
        process_outcome_snapshot(&cancelled, &repository_id),
    );
    cancellation_mcp.finish();

    let expected: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/mcp/batch-process-outcomes-v1.json"
    ))
    .expect("batch process outcome golden is valid JSON");
    assert_eq!(
        Value::Object(observed),
        expected["cases"],
        "public process batch outcomes drifted"
    );

    daemon.finish();
}

#[test]
fn batch_preserves_unrecognized_source_warnings_for_empty_queries() {
    let _guard = process_test_guard();
    let fixture = process_fixture();
    let repository_root = fixture.path().join("repository");
    fs::create_dir_all(repository_root.join("src")).expect("fixture directory is created");
    fs::write(
        repository_root.join("Cargo.toml"),
        "[package]\nname = \"coverage_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("fixture manifest is written");
    fs::write(repository_root.join("src/lib.rs"), "pub fn covered() {}\n")
        .expect("supported source is written");
    fs::write(
        repository_root.join("unknown.sourceblob"),
        "unrecognized source content\n",
    )
    .expect("unrecognized UTF-8 source is written");
    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let daemon_binary = ensure_daemon_binary();
    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(false, &state_dir, &runtime_dir, "developer");
    let index = index_repository_retrying_busy_with_mode(
        &mut mcp,
        "coverage-index",
        &repository_root,
        "deep",
        true,
    );
    assert_success(&index, "repo.index");
    let repository_id = index["result"]["structuredContent"]["data"]["repository_id"]
        .as_str()
        .expect("index has repository identity")
        .to_owned();
    let operation_id = index["result"]["structuredContent"]["data"]["operation_id"]
        .as_str()
        .expect("index has operation identity")
        .to_owned();
    wait_for_publication(&mut mcp, &index, &operation_id);
    wait_for_semantic_freshness(&mut mcp, &repository_id);
    // Coverage records also consume result budget. Compare the same explicit
    // ceiling instead of the different standalone and batch defaults.
    let arguments = json!({
        "query": "__batch_absent__", "search_modes": ["exact"], "max_results": 200
    });
    let mut direct_arguments = arguments.clone();
    direct_arguments["repository"] = json!({"repository_id": repository_id});
    direct_arguments["generation"] = json!("active");
    direct_arguments["budget"] = json!({"max_results": 200});
    let standalone = mcp.call("coverage-standalone", "code.locate", direct_arguments);
    assert_success(&standalone, "code.locate");
    let standalone = &standalone["result"]["structuredContent"];
    assert_eq!(standalone["data"]["matches"], json!([]));
    assert_ne!(standalone["coverage"]["status"], "complete");
    let warning_codes = standalone["warnings"]
        .as_array()
        .expect("warnings are present")
        .iter()
        .map(|warning| warning["code"].clone())
        .collect::<Vec<_>>();
    assert_eq!(
        warning_codes,
        vec![
            json!("coverage_unrecognized"),
            json!("negative_claims_inconclusive")
        ]
    );
    let batch = mcp.call(
        "coverage-batch",
        "query.batch",
        json!({
            "repository": {"repository_id": repository_id},
            "generation": standalone["generation"]["generation_id"],
            "operations": [{
                "id": "find", "tool": "code.locate", "arguments": arguments,
                "local_budget": {"max_results": 200}
            }]
        }),
    );
    assert_success(&batch, "query.batch");
    let batch = &batch["result"]["structuredContent"];
    let child = &batch["data"]["operation_results"][0];
    assert_eq!(child["status"], "ok");
    assert_eq!(child["warnings"], standalone["warnings"], "{batch:#}");
    assert_eq!(batch["warnings"], standalone["warnings"]);
    mcp.finish();
    daemon.finish();
}

fn process_outcome_snapshot(response: &Value, repository_id: &str) -> Value {
    let content = &response["result"]["structuredContent"];
    let encoded = serde_json::to_vec(content).expect("structured batch response serializes");
    let operation_results = content["data"]["operation_results"]
        .as_array()
        .expect("batch response contains ordered operation results")
        .iter()
        .map(|result| {
            json!({
                "id": result["id"],
                "tool": result["tool"],
                "status": result["status"],
                "error_code": result
                    .get("error")
                    .map_or(Value::Null, |error| error["code"].clone()),
                "truncated": result["truncated"]
            })
        })
        .collect::<Vec<_>>();
    let limiting_resources = content["completeness"]["limiting_resources"]
        .as_array()
        .expect("batch completeness has limiting resources")
        .iter()
        .map(|resource| resource["kind"].clone())
        .collect::<Vec<_>>();
    json!({
        "repository_preserved":
            content["repository"]["repository_id"] == Value::String(repository_id.to_owned()),
        "generation_preserved":
            content["data"]["generation_id"] == content["generation"]["generation_id"],
        "batch_status": content["data"]["batch_status"],
        "operation_results": operation_results,
        "truncated": content["truncated"],
        "completeness": {
            "state": content["completeness"]["state"],
            "limiting_resources": limiting_resources
        },
        "warning_codes": content["warnings"]
            .as_array()
            .expect("batch warnings are an array")
            .iter()
            .map(|warning| warning["code"].clone())
            .collect::<Vec<_>>(),
        "usage": {
            "json_bytes_exact": content["usage"]["json_bytes"] == json!(encoded.len()),
            "estimated_tokens_exact": content["usage"]["estimated_tokens"]
                == json!(rootlight_mcp_contract::accounting::estimate_tokens(encoded.len()))
        }
    })
}

fn dispatch_arguments(tool: BatchTool, symbol: &Value, source_ref: &Value) -> Value {
    match tool {
        BatchTool::CodeLocate => {
            json!({"query": "__batch_absent__", "search_modes": ["exact"]})
        }
        BatchTool::SymbolExplain => json!({"symbol_ids": [symbol.clone()]}),
        BatchTool::SymbolRelationships => {
            json!({"symbol_ids": [symbol.clone()], "relations": ["calls"]})
        }
        BatchTool::FlowTrace => {
            json!({"from": {"symbol_id": symbol.clone()}, "relations": ["calls"]})
        }
        BatchTool::ChangeImpact => json!({"change": {"symbol_ids": [symbol.clone()]}}),
        BatchTool::TestsSelect => json!({"seeds": {"symbols": [symbol.clone()]}}),
        BatchTool::ArchitectureOverview => json!({}),
        BatchTool::ArchitectureCycles => {
            json!({"projection": {"relations": ["calls"], "level": "symbol"}})
        }
        BatchTool::CodeDead => json!({}),
        BatchTool::PlanChange => {
            json!({
                "objective": "bug_fix",
                "objective_text": "fixture",
                "targets": [{"symbol_id": symbol.clone()}]
            })
        }
        BatchTool::ContextPack => {
            json!({
                "task": "fixture",
                "seeds": {"symbols": [symbol.clone()]},
                "token_budget": 4_500
            })
        }
        BatchTool::SourceRead => {
            json!({"references": [{"source_ref": source_ref.clone()}]})
        }
    }
}

fn assert_process_profile_semantics(mcp: &mut McpProcess, repository_id: &str) {
    let success = |id: &str| {
        json!({
            "id": id,
            "tool": "code.locate",
            "arguments": {"query": "__batch_absent__", "search_modes": ["exact"]}
        })
    };

    let mut semantic_outcomes = Vec::new();
    for profile in ["compact", "standard", "evidence"] {
        let response = mcp.call(
            &format!("batch-profile-{profile}"),
            "query.batch",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": "active",
                "operations": [success("first"), success("second")],
                "response_profile": profile
            }),
        );
        assert_success(&response, "query.batch");
        let content = &response["result"]["structuredContent"];
        semantic_outcomes.push(json!({
            "repository": content["repository"],
            "generation": content["generation"],
            "batch_status": content["data"]["batch_status"],
            "operation_results": content["data"]["operation_results"]
                .as_array()
                .expect("profiled batch has operation results")
                .iter()
                .map(|result| json!({
                    "id": result["id"],
                    "tool": result["tool"],
                    "status": result["status"]
                }))
                .collect::<Vec<_>>(),
        }));
    }
    assert!(
        semantic_outcomes
            .windows(2)
            .all(|window| window[0] == window[1]),
        "response profiles changed batch identity or terminal semantics: {semantic_outcomes:#?}"
    );
}

fn wait_for_publication(mcp: &mut McpProcess, index: &Value, operation_id: &str) {
    let initial_state = index["result"]["structuredContent"]["data"]["state"].as_str();
    if initial_state == Some("published") {
        return;
    }
    let deadline = Instant::now() + PUBLICATION_TIMEOUT;
    for attempt in 0_u64.. {
        let status = mcp.call(
            &format!("operation-{attempt}"),
            "operation.status",
            json!({"operation_id": operation_id, "wait_ms": 1_000}),
        );
        let error = &status["result"]["structuredContent"]["error"];
        if error["code"] == "BUSY" && error["retryable"] == true {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let retry_after = Duration::from_millis(
                error["retry_after_ms"]
                    .as_u64()
                    .unwrap_or(25)
                    .clamp(1, 1_000),
            );
            std::thread::sleep(retry_after.min(deadline.saturating_duration_since(now)));
            continue;
        }
        assert_success(&status, "operation.status");
        let data = &status["result"]["structuredContent"]["data"];
        match data["operation"]["state"].as_str() {
            Some("published") => return,
            Some("failed" | "cancelled") => {
                panic!("fixture indexing terminated without publication: {status:#}")
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    panic!("fixture indexing did not publish within the bounded wait");
}

fn wait_for_semantic_freshness(mcp: &mut McpProcess, repository_id: &str) {
    // Detached deep indexing may publish its structural stage before semantic
    // refinement completes. Golden responses must observe one terminal state.
    let deadline = Instant::now() + PUBLICATION_TIMEOUT;
    for attempt in 0_u64.. {
        let status = mcp.call(
            &format!("semantic-status-{attempt}"),
            "repo.status",
            json!({
                "repository": {"repository_id": repository_id},
                "generation": "active",
                "require_freshness": "semantic"
            }),
        );
        let error = &status["result"]["structuredContent"]["error"];
        if error["code"] == "BUSY" && error["retryable"] == true {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let retry_after = Duration::from_millis(
                error["retry_after_ms"]
                    .as_u64()
                    .unwrap_or(25)
                    .clamp(1, 1_000),
            );
            thread::sleep(retry_after.min(deadline.saturating_duration_since(now)));
            continue;
        }
        assert_success(&status, "repo.status");
        assert_eq!(
            status["result"]["structuredContent"]["generation"]["semantic_freshness"], "current",
            "semantic freshness requirement returned a non-current generation"
        );
        return;
    }
    panic!("fixture semantic refinement did not publish within the bounded wait");
}

fn index_repository_retrying_busy(mcp: &mut McpProcess, request_id: &str, root: &Path) -> Value {
    index_repository_retrying_busy_with_mode(mcp, request_id, root, "structural", false)
}

fn index_repository_retrying_busy_with_mode(
    mcp: &mut McpProcess,
    request_id: &str,
    root: &Path,
    mode: &str,
    detached: bool,
) -> Value {
    let arguments = json!({
        "root": root,
        "mode": mode,
        "detached": detached
    });
    process_support::retry_transient_busy(request_id, |attempt_id| {
        mcp.call(attempt_id, "repo.index", arguments.clone())
    })
}

#[test]
fn setup_retry_replays_only_retryable_busy() {
    let attempts = std::cell::Cell::new(0_u8);
    let response = process_support::retry_transient_busy("fixture-index", |request_id| {
        let attempt = attempts.get().saturating_add(1);
        attempts.set(attempt);
        if attempt == 1 {
            json!({
                "id": request_id,
                "result": {
                    "structuredContent": {
                        "error": {
                            "code": "BUSY",
                            "retryable": true,
                            "retry_after_ms": 1
                        }
                    }
                }
            })
        } else {
            json!({"id": request_id, "result": {"structuredContent": {"data": {}}}})
        }
    });
    assert_eq!(attempts.get(), 2);
    assert_eq!(response["id"], "fixture-index-attempt-2");

    attempts.set(0);
    let response = process_support::retry_transient_busy("cold-fixture", |request_id| {
        let attempt = attempts.get().saturating_add(1);
        attempts.set(attempt);
        if attempt <= 3 {
            json!({
                "id": request_id,
                "result": {
                    "structuredContent": {
                        "error": {
                            "code": "BUSY",
                            "retryable": true,
                            "retry_after_ms": 1
                        }
                    }
                }
            })
        } else {
            json!({"id": request_id, "result": {"structuredContent": {"data": {}}}})
        }
    });
    assert_eq!(attempts.get(), 4);
    assert_eq!(response["id"], "cold-fixture-attempt-4");

    attempts.set(0);
    let response = process_support::retry_transient_busy("terminal", |request_id| {
        attempts.set(attempts.get().saturating_add(1));
        json!({
            "id": request_id,
            "result": {
                "structuredContent": {
                    "error": {"code": "BUSY", "retryable": false}
                }
            }
        })
    });
    assert_eq!(attempts.get(), 1);
    assert_eq!(response["id"], "terminal-attempt-1");
}

fn process_test_guard() -> MutexGuard<'static, ()> {
    static PROCESS_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    PROCESS_TEST_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn process_fixture() -> tempfile::TempDir {
    process_support::private_process_tempdir("rl-batch-")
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

fn assert_standalone_batch_parity(standalone: &Value, batch: &Value, tool: &str) {
    assert_success(standalone, tool);
    assert_success(batch, "query.batch");
    let standalone = &standalone["result"]["structuredContent"];
    let batch = &batch["result"]["structuredContent"];
    let operation = &batch["data"]["operation_results"][0];

    assert_eq!(batch["data"]["batch_status"], "ok");
    assert_eq!(operation["tool"], tool);
    assert_eq!(operation["status"], "ok");
    assert!(operation.get("error").is_none());
    assert_eq!(operation["data"], standalone["data"]);
    assert_eq!(operation["truncated"], standalone["truncated"]);
    assert_eq!(operation["next_cursor"], standalone["next_cursor"]);

    assert_eq!(
        batch["repository"]["repository_id"],
        standalone["repository"]["repository_id"]
    );
    assert_eq!(batch["generation"], standalone["generation"]);
    assert_eq!(
        batch["data"]["generation_id"],
        standalone["generation"]["generation_id"]
    );
    assert_eq!(batch["trust"], standalone["trust"]);
    assert_eq!(batch["truncated"], standalone["truncated"]);
    assert_eq!(batch["completeness"], standalone["completeness"]);
}

fn ensure_daemon_binary() -> PathBuf {
    let mcp_binary = PathBuf::from(env!("CARGO_BIN_EXE_rootlight-mcp"));
    let profile_dir = mcp_binary
        .parent()
        .expect("MCP binary has a profile directory");
    let daemon = profile_dir.join(format!("rootlight-daemon{}", std::env::consts::EXE_SUFFIX));
    let target_dir = profile_dir
        .parent()
        .expect("profile directory belongs to a Cargo target directory");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    // The process contract evolves with the generated daemon schema. Let Cargo
    // refresh both first-party siblings: deep fixtures require the project
    // adapter even when no earlier test or workspace build produced it.
    let output = Command::new(cargo)
        .current_dir(&workspace)
        .args([
            OsStr::new("build"),
            OsStr::new("--locked"),
            OsStr::new("--offline"),
            OsStr::new("-p"),
            OsStr::new("rootlight-daemon"),
            OsStr::new("-p"),
            OsStr::new("rootlight-adapter-host"),
            OsStr::new("--bins"),
            OsStr::new("--target-dir"),
        ])
        .arg(target_dir)
        .arg("--profile")
        .arg(process_support::cargo_profile_for_binary(&mcp_binary))
        .output()
        .expect("test-only daemon build starts");
    assert!(
        output.status.success(),
        "test-only daemon build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(daemon.is_file(), "daemon build did not produce {daemon:?}");
    let adapter = profile_dir.join(format!(
        "rootlight-adapter-host{}",
        std::env::consts::EXE_SUFFIX
    ));
    assert!(
        adapter.is_file(),
        "project adapter build did not produce {adapter:?}"
    );
    daemon
}

fn build_batch_hook_mcp() -> PathBuf {
    let mcp_binary = PathBuf::from(env!("CARGO_BIN_EXE_rootlight-mcp"));
    let profile_dir = mcp_binary
        .parent()
        .expect("MCP binary has a profile directory");
    let target_dir = profile_dir
        .parent()
        .expect("profile directory belongs to a Cargo target directory");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(&workspace)
        .args([
            OsStr::new("build"),
            OsStr::new("--locked"),
            OsStr::new("--offline"),
            OsStr::new("-p"),
            OsStr::new("rootlight-mcp"),
            OsStr::new("--bin"),
            OsStr::new("rootlight-mcp"),
            OsStr::new("--features"),
            OsStr::new("process-test-hooks"),
            OsStr::new("--target-dir"),
        ])
        .arg(target_dir)
        .arg("--profile")
        .arg(process_support::cargo_profile_for_binary(&mcp_binary))
        .output()
        .expect("batch hook MCP build starts");
    assert!(
        output.status.success(),
        "batch hook MCP build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let binary = profile_dir.join(format!("rootlight-mcp{}", std::env::consts::EXE_SUFFIX));
    assert!(binary.is_file(), "batch hook MCP binary is present");
    binary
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
            .stderr(Stdio::null())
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
                panic!("daemon exited before publishing discovery");
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!("daemon did not publish discovery within the startup bound");
    }

    fn finish(&mut self) {
        let mut input = self.input.take().expect("daemon stdin is retained");
        input
            .write_all(SUPERVISED_SHUTDOWN_COMMAND)
            .and_then(|()| input.flush())
            .expect("supervised daemon shutdown request is delivered");
        let status = wait_for_exit(
            self.child.as_mut().expect("daemon child is retained"),
            SHUTDOWN_TIMEOUT,
        );
        drop(input);
        assert!(status.success(), "daemon process exits successfully");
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
    output: Option<BufReader<ChildStdout>>,
}

impl McpProcess {
    fn spawn(transport_only: bool, state_dir: &Path, runtime_dir: &Path, profile: &str) -> Self {
        Self::spawn_with_binary(
            Path::new(env!("CARGO_BIN_EXE_rootlight-mcp")),
            transport_only,
            state_dir,
            runtime_dir,
            profile,
            false,
        )
    }

    fn spawn_with_binary(
        binary: &Path,
        transport_only: bool,
        state_dir: &Path,
        runtime_dir: &Path,
        profile: &str,
        cancel_batch_child: bool,
    ) -> Self {
        let mut command = Command::new(binary);
        if transport_only {
            command.arg("--transport-only");
        }
        if cancel_batch_child {
            command.env("ROOTLIGHT_PROCESS_TEST_BATCH_CANCEL", "1");
        }
        let mut child = command
            .current_dir(
                state_dir
                    .parent()
                    .expect("fixture state directory has a launch root"),
            )
            .env("ROOTLIGHT_STATE_DIR", state_dir)
            .env("ROOTLIGHT_RUNTIME_DIR", runtime_dir)
            .env("ROOTLIGHT_MCP_PROFILE", profile)
            .env("ROOTLIGHT_MCP_PROFILE_CEILING", profile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("MCP fixture process starts");
        let mut process = Self {
            input: child.stdin.take(),
            output: child.stdout.take().map(BufReader::new),
            child: Some(child),
        };
        process.write(&json!({
            "jsonrpc": "2.0",
            "id": "initialize",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "batch-process", "version": "1.0"},
                "initializationOptions": {"rootlight_exposure_profile": profile}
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

    fn read(&mut self) -> Value {
        let mut line = String::new();
        self.output
            .as_mut()
            .expect("MCP stdout is retained")
            .read_line(&mut line)
            .expect("MCP response reads");
        serde_json::from_str(&line).expect("MCP response is valid JSON")
    }

    fn finish(&mut self) {
        self.input.take();
        self.output.take();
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
    }
}

impl Drop for McpProcess {
    fn drop(&mut self) {
        self.input.take();
        self.output.take();
        terminate(&mut self.child);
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
