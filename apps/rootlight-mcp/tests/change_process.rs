//! Production-process evidence for change, test, history, and planning tools.
//!
//! The matrix crosses MCP stdio and the supervised daemon, including every
//! public history and planning selector.

mod process_support;

use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rootlight_ids::GenerationId;
use serde_json::{Value, json};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const SUPERVISED_SHUTDOWN_COMMAND: &[u8] = b"shutdown\n";
#[test]
fn change_tools_preserve_truthful_contracts_across_processes() {
    let fixture = process_support::private_process_tempdir("rl-change-");
    let state_dir = fixture.path().join("state");
    let runtime_dir = fixture.path().join("runtime");
    let repository_root = fixture.path().join("repository");
    write_history_retention_config(&state_dir, &runtime_dir);
    write_repository_revision(&repository_root, false);
    initialize_git_repository(&repository_root);
    commit_repository(&repository_root, "base");
    let base_revision = git_stdout(&repository_root, &["rev-parse", "HEAD"]);
    let daemon_binary = ensure_daemon_binary();
    let mut daemon = DaemonProcess::spawn(&daemon_binary, &state_dir, &runtime_dir);
    daemon.wait_until_ready(&runtime_dir);
    let mut mcp = McpProcess::spawn(false, &state_dir, &runtime_dir);

    let first = index_repository(&mut mcp, &repository_root, "first");
    write_repository_revision(&repository_root, true);
    commit_repository(&repository_root, "head");
    let head_revision = git_stdout(&repository_root, &["rev-parse", "HEAD"]);
    let second = index_repository(&mut mcp, &repository_root, "second");
    // Git refs follow active publication even when a rebuild preserves committed bytes.
    let rebuilt = index_repository_with_mode(&mut mcp, &repository_root, "same-head", "rebuild");
    assert_eq!(rebuilt.repository_id, second.repository_id);
    assert_ne!(rebuilt.generation_id, second.generation_id);
    let symbol_id = locate_symbol(&mut mcp, &second, "change_target");
    assert_git_history_selectors_are_admitted(
        &mut mcp,
        &second,
        &repository_root,
        &base_revision,
        &head_revision,
    );
    fs::write(
        repository_root.join("src/lib.rs"),
        concat!(
            "pub fn change_target() -> usize { change_helper() }\n",
            "fn change_helper() -> usize { 3 }\n",
            "pub fn added_surface() -> usize { change_target() }\n",
        ),
    )
    .expect("working-tree fixture change is written");
    assert_eq!(
        first.repository_id, second.repository_id,
        "reindexing the same root preserves repository identity"
    );
    assert_ne!(
        first.generation_id, second.generation_id,
        "the changed repository publishes a distinct generation"
    );
    assert_dirty_head_requires_indexed_history(&mut mcp, &second);

    let descriptions = tool_descriptions(&mut mcp);
    for tool in [
        "change.impact",
        "tests.select",
        "history.compare",
        "plan.change",
    ] {
        let description = descriptions
            .iter()
            .find(|candidate| candidate["name"] == tool)
            .and_then(|candidate| candidate["description"].as_str())
            .unwrap_or_else(|| panic!("{tool} is absent from tools/list"));
        assert!(
            !description.contains("unsupported"),
            "{tool} still advertises an implemented selector as unsupported"
        );
    }

    let revision_range = format!("{base_revision}..{head_revision}");
    let calls = change_tool_calls(&first, &second, &symbol_id, &revision_range);
    for (call_index, (tool, arguments)) in calls.iter().enumerate() {
        let first_response = mcp.call(
            &format!("change-{call_index}-first"),
            tool,
            arguments.clone(),
        );
        assert_success(&first_response, tool);
        let output = &first_response["result"]["structuredContent"];
        assert_common_read_contract(tool, output, &second);
        assert_tool_data(tool, output, &first, &second);

        let repeated = mcp.call(
            &format!("change-{call_index}-repeat"),
            tool,
            arguments.clone(),
        );
        assert_success(&repeated, tool);
        let repeated = &repeated["result"]["structuredContent"];
        for field in ["repository", "coverage", "next_cursor", "trust"] {
            assert_eq!(
                output[field], repeated[field],
                "{tool} changed deterministic field {field}"
            );
        }
        let budget_limited_plan = *tool == "plan.change"
            && (has_shared_budget_evidence_omission(output)
                || has_shared_budget_evidence_omission(repeated)
                || has_budget_limited_completeness(output)
                || has_budget_limited_completeness(repeated));
        if !budget_limited_plan {
            for field in ["completeness", "truncated"] {
                assert_eq!(
                    output[field], repeated[field],
                    "{tool} changed deterministic field {field}"
                );
            }
        }
        assert_repeated_tool_data(tool, output, repeated);
        assert_generation_identity_and_monotone_freshness(tool, output, repeated);

        if matches!(*tool, "change.impact" | "tests.select") {
            let retained = mcp.call_version(
                &format!("change-{call_index}-retained"),
                tool,
                arguments.clone(),
                "1.0",
            );
            assert_success(&retained, tool);
            let retained = &retained["result"]["structuredContent"];
            assert_eq!(retained["schema_version"], "1.0");
            if *tool == "tests.select" {
                assert!(
                    retained["data"]["coverage_strategy"]
                        .get("build_target_signals")
                        .is_none()
                );
                for test in retained["data"]["tests"]
                    .as_array()
                    .expect("retained tests.select returns ranked tests")
                {
                    assert!(test.get("framework").is_none());
                }
            }
        }
        if matches!(*tool, "history.compare" | "plan.change") {
            let retained = mcp.call_version(
                &format!("change-{call_index}-retained"),
                tool,
                retained_analysis_arguments(tool, arguments.clone()),
                "1.0",
            );
            assert_success(&retained, tool);
            assert_eq!(
                retained["result"]["structuredContent"]["schema_version"],
                "1.0"
            );
        }
    }

    assert_supported_profiles(&mut mcp, &first, &second, &symbol_id, &revision_range);
    assert_hard_budgets_are_public(&mut mcp, &first, &second, &symbol_id, &revision_range);
    assert_plan_objectives_are_served(&mut mcp, &second, &symbol_id);
    assert_history_absence_is_distinct_from_empty(&mut mcp, &second);

    mcp.finish();
    daemon.finish();
}

fn write_history_retention_config(state_dir: &Path, runtime_dir: &Path) {
    let paths =
        rootlight_runtime::RuntimePaths::new(state_dir.to_path_buf(), runtime_dir.to_path_buf())
            .expect("isolated process paths are valid");
    paths
        .prepare_owner()
        .expect("isolated process paths become owner-private");
    let mut output = rootlight_runtime::PrivateOutputFile::create(&paths.user_config_path())
        .expect("private history fixture retention config creates");
    output
        .write_all(b"version = \"1.2\"\n[storage]\nretained_generations = 8\n")
        .expect("history fixture retention config writes");
    output
        .commit()
        .expect("history fixture retention config commits");
    paths
        .read_user_config(256 * 1024)
        .expect("history fixture retention config is secure")
        .expect("history fixture retention config exists");
}

fn assert_repeated_tool_data(tool: &str, first: &Value, repeated: &Value) {
    if first["data"] == repeated["data"] {
        return;
    }

    assert_eq!(
        tool, "plan.change",
        "{tool} changed deterministic data without a bounded evidence provider"
    );
    for response in [first, repeated] {
        if has_shared_budget_evidence_omission(response) {
            assert_eq!(response["truncated"], true);
            assert_eq!(response["completeness"]["state"], "truncated");
            assert_eq!(response["next_cursor"], Value::Null);
        }
    }
    assert!(
        has_shared_budget_evidence_omission(first)
            || has_shared_budget_evidence_omission(repeated)
            || has_budget_limited_completeness(first)
            || has_budget_limited_completeness(repeated),
        "plan.change changed evidence without an explicit budget limitation"
    );
    assert_eq!(
        stable_plan_change_data(first),
        stable_plan_change_data(repeated),
        "plan.change changed structural plan data while evidence was budget-limited"
    );
}

fn has_shared_budget_evidence_omission(response: &Value) -> bool {
    response["data"]["provider_coverage"]
        .as_array()
        .is_some_and(|providers| {
            providers.iter().any(|provider| {
                provider["omission"]["reason"]
                    .as_str()
                    .is_some_and(|reason| reason == "shared_budget_exhausted")
            })
        })
}

fn has_budget_limited_completeness(response: &Value) -> bool {
    response["completeness"]["limiting_resources"]
        .as_array()
        .is_some_and(|resources| {
            resources
                .iter()
                .any(|resource| resource["kind"] == "estimated_tokens")
        })
}

fn stable_plan_change_data(response: &Value) -> Value {
    let mut data = response["data"].clone();
    let data = data.as_object_mut().expect("plan.change data is an object");
    data.remove("provider_coverage");
    for step in data["plan"]
        .as_array_mut()
        .expect("plan.change returns plan steps")
    {
        step.as_object_mut()
            .expect("plan.change step is an object")
            .remove("evidence_refs");
    }
    Value::Object(data.clone())
}

#[test]
fn repeated_plan_comparison_accepts_only_explicit_budget_limited_evidence() {
    let complete = json!({
        "data": {
            "plan": [{"step": 1, "action": "inspect", "evidence_refs": ["impact:000"]}],
            "provider_coverage": [{
                "provider": "change_impact",
                "state": "complete",
                "evidence": [{"evidence_id": "impact:000"}]
            }]
        },
        "truncated": false,
        "completeness": {"state": "complete"},
        "next_cursor": null
    });
    let budget_limited = json!({
        "data": {
            "plan": [{"step": 1, "action": "inspect", "evidence_refs": []}],
            "provider_coverage": [{
                "provider": "change_impact",
                "state": "partial",
                "evidence": [],
                "omission": {"reason": "shared_budget_exhausted"}
            }]
        },
        "truncated": true,
        "completeness": {"state": "truncated"},
        "next_cursor": null
    });

    assert_repeated_tool_data("plan.change", &complete, &budget_limited);
}

fn assert_dirty_head_requires_indexed_history(mcp: &mut McpProcess, second: &IndexReceipt) {
    let response = mcp.call(
        "change-dirty-git-head",
        "history.compare",
        json!({
            "repository": {"repository_id": second.repository_id},
            "base": {"git": "HEAD"},
            "head": {"git": "working_tree"},
            "max_results": 20
        }),
    );
    assert_public_error(&response, "INCOMPLETE_COVERAGE");
}

fn change_tool_calls(
    first: &IndexReceipt,
    second: &IndexReceipt,
    symbol_id: &str,
    revision_range: &str,
) -> [(&'static str, Value); 4] {
    let repository = || json!({"repository_id": second.repository_id});
    let generation = || Value::String(second.generation_id.clone());
    [
        (
            "change.impact",
            json!({
                "repository": repository(),
                "generation": generation(),
                "change": {
                    "symbol_ids": [symbol_id],
                    "paths": ["src/lib.rs"],
                    "working_tree": "all",
                    "revision_range": revision_range
                },
                "scope": {
                    "paths": ["src"],
                    "packages": ["change_process_fixture"],
                    "services": ["change_process_fixture"]
                },
                "relation_policy": "conservative",
                "include_history": true,
                "max_depth": 3,
                "include_tests": true,
                "min_confidence": 0
            }),
        ),
        (
            "tests.select",
            json!({
                "repository": repository(),
                "generation": generation(),
                "seeds": {
                    "symbols": [symbol_id],
                    "paths": ["src/lib.rs"],
                    "change": {
                        "working_tree": "all",
                        "revision_range": revision_range
                    },
                    "build_targets": ["change_process_fixture"]
                },
                "test_kinds": ["unit", "integration", "e2e", "contract", "static", "build"],
                "frameworks": ["rust-test"],
                "max_tests": 20,
                "execution_budget": {
                    "max_total_ms": 120_000,
                    "max_slow_tests": 10
                },
                "include_commands": true
            }),
        ),
        (
            "history.compare",
            json!({
                "repository": repository(),
                "base": first.generation_id,
                "head": second.generation_id,
                "scope": {
                    "paths": ["src"],
                    "packages": ["change_process_fixture"],
                    "services": ["change_process_fixture"],
                    "symbols": [symbol_id]
                },
                "change_kinds": [
                    "entities",
                    "signatures",
                    "relations",
                    "architecture",
                    "ownership",
                    "tests",
                    "routes",
                    "data"
                ],
                "include_unchanged_context": true,
                "max_results": 100,
                "profile": "evidence"
            }),
        ),
        (
            "plan.change",
            json!({
                "repository": repository(),
                "generation": generation(),
                "objective": "bug_fix",
                "objective_text": "preserve the public result while correcting the helper",
                "targets": [
                    {"symbol_id": symbol_id},
                    {"package": "change_process_fixture"},
                    {"route": "change_target"},
                    {"located": "change_target"}
                ],
                "constraints": [
                    "preserve public behavior",
                    "avoid a schema change"
                ],
                "change_context": {
                    "symbol_ids": [symbol_id],
                    "paths": ["src/lib.rs"],
                    "revision_range": revision_range
                },
                "max_steps": 12
            }),
        ),
    ]
}

fn assert_generation_identity_and_monotone_freshness(tool: &str, first: &Value, repeated: &Value) {
    for field in ["generation_id", "parent_generation"] {
        assert_eq!(
            first["generation"][field], repeated["generation"][field],
            "{tool} changed generation identity field {field}"
        );
    }
    for field in ["structural_freshness", "semantic_freshness"] {
        let before = &first["generation"][field];
        let after = &repeated["generation"][field];
        assert!(
            before == after
                || ((before == "current" || before == "stale") && after == "superseded"),
            "{tool} reported a non-monotone generation freshness transition for {field}: \
             {before:?} -> {after:?}"
        );
    }
}

fn retained_analysis_arguments(tool: &str, mut arguments: Value) -> Value {
    if tool == "history.compare" {
        arguments["scope"]
            .as_object_mut()
            .expect("history scope is an object")
            .remove("services");
    } else {
        arguments["targets"] = json!([{
            "symbol_id": arguments["change_context"]["symbol_ids"][0].clone()
        }]);
    }
    arguments
}

fn assert_git_history_selectors_are_admitted(
    mcp: &mut McpProcess,
    second: &IndexReceipt,
    repository_root: &Path,
    base_revision: &str,
    head_revision: &str,
) {
    let current = mcp.call(
        "change-current-git-history",
        "history.compare",
        json!({
            "repository": {"repository_id": second.repository_id},
            "base": {"git": head_revision},
            "head": {"git": "HEAD"},
            "max_results": 20
        }),
    );
    assert_success(&current, "history.compare");
    let current = &current["result"]["structuredContent"];
    let selected = IndexReceipt {
        repository_id: second.repository_id.clone(),
        generation_id: required_string(
            &current["data"]["matched_states"]["head_generation"],
            "Git-selected head generation",
        ),
    };
    assert_ne!(selected.generation_id, second.generation_id);
    assert_eq!(
        current["data"]["matched_states"]["base_generation"], selected.generation_id,
        "both clean HEAD selectors must resolve to the same publication"
    );
    assert_common_read_contract("history.compare", current, &selected);
    assert_eq!(current["generation"]["structural_freshness"], "current");
    assert_eq!(current["data"]["changes"], json!([]));
    assert_eq!(current["data"]["lineage"], json!([]));
    assert_generation_source_matches_git(mcp, &selected, repository_root, head_revision);

    let unavailable = mcp.call(
        "change-unindexed-git-history",
        "history.compare",
        json!({
            "repository": {"repository_id": second.repository_id},
            "base": {"git": base_revision},
            "head": {"git": "HEAD"},
            "max_results": 20
        }),
    );
    assert_public_error(&unavailable, "INCOMPLETE_COVERAGE");
}

fn assert_generation_source_matches_git(
    mcp: &mut McpProcess,
    selected: &IndexReceipt,
    repository_root: &Path,
    revision: &str,
) {
    let located = mcp.call(
        "change-git-source-locate",
        "code.locate",
        json!({
            "repository": {"repository_id": selected.repository_id},
            "generation": selected.generation_id,
            "query": "src/lib.rs",
            "search_modes": ["path"],
            "kinds": ["file"],
            "scope": {"paths": ["src/lib.rs"]},
            "response_profile": "evidence"
        }),
    );
    assert_success(&located, "code.locate");
    let output = &located["result"]["structuredContent"];
    assert_common_read_contract("code.locate", output, selected);
    let matches = output["data"]["matches"]
        .as_array()
        .expect("selected generation returns source matches");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["path"], "src/lib.rs");
    assert_eq!(matches[0]["kind"], "file");
    let source_ref = &matches[0]["source_ref"];
    assert_eq!(source_ref["generation"], selected.generation_id);
    assert_eq!(source_ref["repository"], selected.repository_id);
    let source = mcp.call(
        "change-git-source-read",
        "source.read",
        json!({
            "repository": {"repository_id": selected.repository_id},
            "generation": selected.generation_id,
            "references": [{"source_ref": source_ref}],
            "encoding": "utf8_lossless_when_valid"
        }),
    );
    assert_success(&source, "source.read");
    let output = &source["result"]["structuredContent"];
    assert_common_read_contract("source.read", output, selected);
    assert_eq!(output["truncated"], false);
    let chunks = output["data"]["chunks"]
        .as_array()
        .expect("selected generation returns source chunks");
    assert_eq!(chunks.len(), 1);
    let content = chunks[0]["content"]
        .as_str()
        .expect("committed fixture source is lossless UTF-8");
    let committed = Command::new("git")
        .current_dir(repository_root)
        .args(["show", &format!("{revision}:src/lib.rs")])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("committed fixture source is readable");
    assert!(committed.status.success());
    assert_eq!(content.as_bytes(), committed.stdout);
}

fn assert_tool_data(tool: &str, output: &Value, first: &IndexReceipt, second: &IndexReceipt) {
    match tool {
        "change.impact" => {
            assert!(
                !output["data"]["resolved_changes"]
                    .as_array()
                    .expect("change.impact returns resolved changes")
                    .is_empty()
            );
            assert!(output["data"]["impacted"].is_array());
            assert!(output["data"]["tests"].is_array());
            assert!(output["data"]["risk_summary"]["coverage"].is_string());
        }
        "tests.select" => {
            assert!(output["data"]["tests"].is_array());
            assert!(output["data"]["gaps"].is_array());
            for signal in [
                "direct_edges",
                "transitive_signals",
                "history_signals",
                "file_colocation_signals",
                "build_target_signals",
            ] {
                assert!(
                    output["data"]["coverage_strategy"][signal]
                        .as_bool()
                        .is_some(),
                    "tests.select omitted coverage signal {signal}"
                );
            }
            for selected in output["data"]["tests"]
                .as_array()
                .expect("tests.select returns ranked tests")
            {
                assert!(
                    !selected["why"]
                        .as_array()
                        .expect("a selected test explains its evidence")
                        .is_empty()
                );
                assert!(selected["score"].as_u64().is_some());
            }
            assert!(
                !output["data"]["tests"]
                    .as_array()
                    .expect("tests.select returns tests")
                    .is_empty()
                    || !output["data"]["gaps"]
                        .as_array()
                        .expect("tests.select returns gaps")
                        .is_empty(),
                "test selection must return evidence or an explicit coverage gap"
            );
        }
        "history.compare" => {
            assert_eq!(
                output["data"]["matched_states"]["base_generation"],
                first.generation_id
            );
            assert_eq!(
                output["data"]["matched_states"]["head_generation"],
                second.generation_id
            );
            assert!(
                !output["data"]["changes"]
                    .as_array()
                    .expect("history.compare returns semantic changes")
                    .is_empty(),
                "the added fixture function must not compare as an empty delta"
            );
            assert!(output["data"]["matched_states"]["coverage"].is_string());
            assert!(output["data"]["lineage"].is_array());
        }
        "plan.change" => {
            let plan = output["data"]["plan"]
                .as_array()
                .expect("plan.change returns an ordered plan");
            assert!(!plan.is_empty());
            for (index, step) in plan.iter().enumerate() {
                assert_eq!(
                    step["step"].as_u64(),
                    u64::try_from(index + 1).ok(),
                    "plan.change step ordinals are contiguous"
                );
                assert!(step["depends_on"].is_array());
                assert!(step["risks"].is_array());
                assert!(
                    step["rationale"]
                        .as_str()
                        .is_some_and(|rationale| !rationale.is_empty())
                );
                assert!(step["evidence_refs"].is_array());
            }
            let provider_coverage = output["data"]["provider_coverage"]
                .as_array()
                .expect("plan.change reports every evidence provider");
            assert_eq!(provider_coverage.len(), 7);
            assert_eq!(
                provider_coverage
                    .iter()
                    .map(|coverage| coverage["provider"].as_str())
                    .collect::<Vec<_>>(),
                vec![
                    Some("change_impact"),
                    Some("relationships"),
                    Some("tests"),
                    Some("architecture"),
                    Some("history"),
                    Some("source"),
                    Some("ownership"),
                ]
            );
            for coverage in provider_coverage {
                assert!(coverage["state"].is_string());
                assert!(coverage["evidence"].is_array());
                if matches!(coverage["state"].as_str(), Some("unsupported" | "omitted")) {
                    assert!(coverage["omission"]["reason"].is_string());
                }
            }
            assert!(output["data"]["affected_scope"]["affected_symbols"].is_number());
            assert!(output["data"]["test_plan"].is_array());
            assert!(output["data"]["open_decisions"].is_array());
            assert!(output["data"]["context_pack_request"].is_object());
        }
        _ => panic!("unexpected change tool {tool}"),
    }
}

fn assert_supported_profiles(
    mcp: &mut McpProcess,
    first: &IndexReceipt,
    second: &IndexReceipt,
    symbol_id: &str,
    revision_range: &str,
) {
    for profile in ["compact", "standard", "evidence"] {
        for (case_index, (tool, mut arguments)) in
            change_tool_calls(first, second, symbol_id, revision_range)
                .into_iter()
                .enumerate()
        {
            arguments["profile"] = json!(profile);
            let response = mcp.call(
                &format!("change-profile-{profile}-{case_index}"),
                tool,
                arguments,
            );
            assert_success(&response, tool);
            let output = &response["result"]["structuredContent"];
            assert_common_read_contract(tool, output, second);
            assert_exact_json_usage(tool, output);
        }
    }
}

fn assert_hard_budgets_are_public(
    mcp: &mut McpProcess,
    first: &IndexReceipt,
    second: &IndexReceipt,
    symbol_id: &str,
    revision_range: &str,
) {
    for (case_index, (tool, mut arguments)) in
        change_tool_calls(first, second, symbol_id, revision_range)
            .into_iter()
            .enumerate()
    {
        arguments["budget"] = json!({"max_tokens": 100});
        if matches!(tool, "change.impact" | "tests.select") {
            arguments["profile"] = json!("evidence");
        }
        let response = mcp.call(&format!("change-budget-{case_index}"), tool, arguments);
        assert_public_error(&response, "BUDGET_EXCEEDED");
        if tool == "plan.change" {
            assert!(
                response.get("error").is_none(),
                "plan.change budget exhaustion must remain a checked tool error, not JSON-RPC -32603: {response:#}"
            );
        }
    }
}

fn assert_plan_objectives_are_served(mcp: &mut McpProcess, second: &IndexReceipt, symbol_id: &str) {
    for objective in ["bug_fix", "refactor", "explanation", "migration", "review"] {
        let response = mcp.call(
            &format!("change-plan-objective-{objective}"),
            "plan.change",
            json!({
                "repository": {"repository_id": second.repository_id},
                "generation": second.generation_id,
                "objective": objective,
                "objective_text": format!("prepare a bounded {objective} plan"),
                "targets": [{"symbol_id": symbol_id}],
                "max_steps": 12
            }),
        );
        assert_success(&response, "plan.change");
        let output = &response["result"]["structuredContent"];
        assert_common_read_contract("plan.change", output, second);
        assert!(
            !output["data"]["plan"]
                .as_array()
                .expect("plan.change returns ordered steps")
                .is_empty()
        );
    }
}

fn assert_history_absence_is_distinct_from_empty(mcp: &mut McpProcess, second: &IndexReceipt) {
    let empty = mcp.call(
        "change-empty-history",
        "history.compare",
        json!({
            "repository": {"repository_id": second.repository_id},
            "base": second.generation_id,
            "head": second.generation_id,
            "change_kinds": ["entities", "signatures"],
            "max_results": 20
        }),
    );
    assert_success(&empty, "history.compare");
    let empty = &empty["result"]["structuredContent"];
    assert_common_read_contract("history.compare", empty, second);
    assert_eq!(empty["data"]["changes"], json!([]));
    assert_eq!(empty["truncated"], false);

    let response = mcp.call(
        "change-missing-history",
        "history.compare",
        json!({
            "repository": {"repository_id": second.repository_id},
            "base": GenerationId::from_bytes([91; 20]),
            "head": second.generation_id,
            "change_kinds": ["entities"],
            "max_results": 20
        }),
    );
    assert_public_error(&response, "STALE_GENERATION");
    assert!(
        response["result"]["structuredContent"]["data"].is_null(),
        "missing history must not serialize an empty successful delta"
    );
}

fn write_repository_revision(root: &Path, changed: bool) {
    fs::create_dir_all(root.join("src")).expect("fixture source directory is created");
    fs::create_dir_all(root.join("tests")).expect("fixture test directory is created");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"change_process_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("fixture manifest is written");
    let source = if changed {
        concat!(
            "pub fn change_target() -> usize { change_helper() }\n",
            "fn change_helper() -> usize { 2 }\n",
            "pub fn added_surface() -> usize { change_target() }\n",
        )
    } else {
        concat!(
            "pub fn change_target() -> usize { change_helper() }\n",
            "fn change_helper() -> usize { 1 }\n",
        )
    };
    fs::write(root.join("src/lib.rs"), source).expect("fixture source is written");
    fs::write(
        root.join("tests/regression.rs"),
        "#[test]\nfn change_target_regression() { assert_eq!(change_process_fixture::change_target(), 2); }\n",
    )
    .expect("fixture test is written");
}

fn initialize_git_repository(root: &Path) {
    run_git(root, &["init", "--quiet"]);
    run_git(root, &["config", "user.name", "Rootlight Test"]);
    run_git(root, &["config", "user.email", "rootlight@example.invalid"]);
}

fn commit_repository(root: &Path, message: &str) {
    run_git(
        root,
        &[
            "add",
            "--",
            "Cargo.toml",
            "src/lib.rs",
            "tests/regression.rs",
        ],
    );
    run_git(root, &["commit", "--quiet", "-m", message]);
}

fn run_git(root: &Path, arguments: &[&str]) {
    let output = Command::new("git")
        .current_dir(root)
        .args(arguments)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("test Git command starts");
    assert!(
        output.status.success(),
        "test Git command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn git_stdout(root: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(root)
        .args(arguments)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("test Git command starts");
    assert!(
        output.status.success(),
        "test Git command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("test Git output is UTF-8")
        .trim()
        .to_owned()
}

fn index_repository(mcp: &mut McpProcess, root: &Path, case: &str) -> IndexReceipt {
    index_repository_with_mode(mcp, root, case, "auto")
}

fn index_repository_with_mode(
    mcp: &mut McpProcess,
    root: &Path,
    case: &str,
    mode: &str,
) -> IndexReceipt {
    let arguments = json!({"root": root, "mode": mode, "detached": false});
    let response = process_support::retry_transient_busy(&format!("index-{case}"), |attempt_id| {
        mcp.call(attempt_id, "repo.index", arguments.clone())
    });
    assert_success(&response, "repo.index");
    let data = &response["result"]["structuredContent"]["data"];
    let repository_id = required_string(&data["repository_id"], "repository identity");
    let operation_id = required_string(&data["operation_id"], "operation identity");
    let generation_id = if data["state"] == "published" {
        required_string(&data["published_generation"], "published generation")
    } else {
        wait_for_publication(mcp, &operation_id)
    };
    IndexReceipt {
        repository_id,
        generation_id,
    }
}

fn wait_for_publication(mcp: &mut McpProcess, operation_id: &str) -> String {
    for attempt in 0..30 {
        let response = mcp.call(
            &format!("operation-{operation_id}-{attempt}"),
            "operation.status",
            json!({"operation_id": operation_id, "wait_ms": 1_000}),
        );
        assert_success(&response, "operation.status");
        let data = &response["result"]["structuredContent"]["data"];
        match data["operation"]["state"].as_str() {
            Some("published") => {
                return required_string(&data["published_generation"], "published generation");
            }
            Some("failed" | "cancelled") => {
                panic!("fixture indexing terminated without publication: {response:#}")
            }
            _ => {}
        }
    }
    panic!("fixture indexing did not publish within the bounded wait");
}

fn locate_symbol(mcp: &mut McpProcess, index: &IndexReceipt, query: &str) -> String {
    let response = mcp.call(
        "change-locate",
        "code.locate",
        json!({
            "repository": {"repository_id": index.repository_id},
            "generation": index.generation_id,
            "query": query,
            "search_modes": ["exact"],
            "max_results": 3
        }),
    );
    assert_success(&response, "code.locate");
    let matches = response["result"]["structuredContent"]["data"]["matches"]
        .as_array()
        .expect("code.locate returns matches");
    assert_eq!(
        matches.len(),
        3,
        "definition and both source files: {matches:#?}"
    );
    assert_eq!(matches[0]["path"], "src/lib.rs");
    let mut source_paths = Vec::new();
    for source in &matches[1..] {
        assert!(source["symbol_id"].is_null());
        assert_eq!(source["kind"], "file");
        source_paths.push(required_string(&source["path"], "source path"));
    }
    source_paths.sort();
    assert_eq!(source_paths, ["src/lib.rs", "tests/regression.rs"]);
    let definition_source = matches[1..]
        .iter()
        .find(|source| source["file_id"] == matches[0]["file_id"])
        .expect("definition file remains separately retrievable");
    process_support::assert_symbol_and_source_matches(&[
        matches[0].clone(),
        definition_source.clone(),
    ]);
    required_string(&matches[0]["symbol_id"], "symbol identity")
}

fn tool_descriptions(mcp: &mut McpProcess) -> Vec<Value> {
    let response = mcp.request("change-tools", "tools/list", json!({}));
    response["result"]["tools"]
        .as_array()
        .expect("tools/list returns tools")
        .clone()
}

fn assert_common_read_contract(tool: &str, output: &Value, index: &IndexReceipt) {
    assert_eq!(
        output["repository"]["repository_id"], index.repository_id,
        "{tool} changed repository identity"
    );
    assert_eq!(
        output["generation"]["generation_id"], index.generation_id,
        "{tool} changed generation identity"
    );
    assert_eq!(output["trust"], "untrusted_repository_data");
    assert!(output["coverage"]["status"].is_string());
    assert!(output["coverage"]["skipped_inputs"].as_u64().is_some());
    assert!(output["completeness"]["state"].is_string());
    assert!(output["completeness"]["limiting_resources"].is_array());
    assert!(output["completeness"]["continuation"].is_string());
    assert!(output["completeness"]["guidance"].is_array());
    assert!(output["truncated"].is_boolean());
    assert!(output.get("next_cursor").is_some());
    for counter in [
        "rows",
        "edges",
        "source_bytes",
        "json_bytes",
        "estimated_tokens",
        "wall_time_ms",
    ] {
        assert!(
            output["usage"][counter].as_u64().is_some(),
            "{tool} omitted usage.{counter}"
        );
    }
    let has_hard_limit = output["completeness"]["limiting_resources"]
        .as_array()
        .expect("completeness limiting resources are an array")
        .iter()
        .any(|resource| !matches!(resource["kind"].as_str(), Some("capability" | "coverage")));
    let expected_truncated = output["completeness"]["state"] == "truncated" || has_hard_limit;
    assert_eq!(
        output["truncated"], expected_truncated,
        "{tool} disagrees about truncation"
    );
}

fn assert_exact_json_usage(tool: &str, output: &Value) {
    let serialized = serde_json::to_vec(output).expect("structured output serializes");
    assert_eq!(
        output["usage"]["json_bytes"].as_u64(),
        u64::try_from(serialized.len()).ok(),
        "{tool} did not report its exact serialized byte count"
    );
}

fn assert_success(response: &Value, tool: &str) {
    assert_ne!(
        response["result"]["isError"], true,
        "{tool} returned a public error: {response:#}"
    );
    assert!(
        response["result"]["structuredContent"].is_object(),
        "{tool} omitted structured content: {response:#}"
    );
}

fn assert_public_error(response: &Value, expected: &str) {
    assert_eq!(
        response["result"]["structuredContent"]["error"]["code"], expected,
        "unexpected process error: {response:#}"
    );
}

fn required_string(value: &Value, field: &str) -> String {
    value
        .as_str()
        .unwrap_or_else(|| panic!("{field} is absent: {value:#}"))
        .to_owned()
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
    // Existing siblings may be stale after an incremental workspace edit.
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
            OsStr::new("--target-dir"),
        ])
        .arg(target_dir)
        .arg("--profile")
        .arg(process_support::cargo_profile_for_binary(&mcp_binary))
        .output()
        .expect("daemon build starts");
    assert!(
        output.status.success(),
        "daemon build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(daemon.is_file(), "daemon build did not produce {daemon:?}");
    daemon
}

#[derive(Debug)]
struct IndexReceipt {
    repository_id: String,
    generation_id: String,
}

struct DaemonProcess {
    child: Option<Child>,
    input: Option<ChildStdin>,
    stderr_path: PathBuf,
}

impl DaemonProcess {
    fn spawn(binary: &Path, state_dir: &Path, runtime_dir: &Path) -> Self {
        let stderr_path = runtime_dir.join("change-daemon.stderr");
        fs::create_dir_all(runtime_dir).expect("daemon runtime directory is available");
        let stderr = fs::File::create(&stderr_path).expect("daemon stderr file is available");
        let mut child = Command::new(binary)
            .arg("--supervised-stdio")
            .env("ROOTLIGHT_STATE_DIR", state_dir)
            .env("ROOTLIGHT_RUNTIME_DIR", runtime_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("isolated daemon process starts");
        let input = child.stdin.take().expect("daemon stdin is piped");
        Self {
            child: Some(child),
            input: Some(input),
            stderr_path,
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
                let stderr = fs::read_to_string(&self.stderr_path)
                    .unwrap_or_else(|error| format!("<daemon stderr unavailable: {error}>"));
                panic!("daemon exited before publishing discovery: {stderr}");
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
        // Keep the pipe open until exit so this test proves the command, rather
        // than an EOF race, initiated graceful shutdown.
        let status = wait_for_exit(
            self.child.as_mut().expect("daemon child is retained"),
            SHUTDOWN_TIMEOUT,
        );
        drop(input);
        let stderr = fs::read_to_string(&self.stderr_path)
            .unwrap_or_else(|error| format!("<daemon stderr unavailable: {error}>"));
        assert!(
            status.success(),
            "daemon process exits successfully: status={status}; stderr={stderr}"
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
    output: BufReader<ChildStdout>,
}

impl McpProcess {
    fn spawn(transport_only: bool, state_dir: &Path, runtime_dir: &Path) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rootlight-mcp"));
        command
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
            .stderr(Stdio::piped());
        if transport_only {
            command.arg("--transport-only");
        }
        let mut child = command.spawn().expect("isolated MCP process starts");
        let input = child.stdin.take().expect("MCP stdin is piped");
        let output = BufReader::new(child.stdout.take().expect("MCP stdout is piped"));
        let mut process = Self {
            child: Some(child),
            input: Some(input),
            output,
        };
        let response = process.request(
            "initialize",
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "change-process", "version": "1.0"},
                "initializationOptions": {"rootlight_exposure_profile": "developer"}
            }),
        );
        assert_eq!(response["id"], "initialize");
        process.write(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }));
        process
    }

    fn call(&mut self, id: &str, tool: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({"name": tool, "arguments": arguments}),
        )
    }

    fn call_version(&mut self, id: &str, tool: &str, arguments: Value, version: &str) -> Value {
        self.request(
            id,
            "tools/call",
            json!({
                "name": tool,
                "arguments": arguments,
                "_meta": {"rootlight/toolContractVersion": version}
            }),
        )
    }

    fn request(&mut self, id: &str, method: &str, params: Value) -> Value {
        self.write(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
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
            .read_line(&mut line)
            .expect("MCP response reads");
        assert!(!line.is_empty(), "MCP process closed stdout");
        serde_json::from_str(&line).expect("MCP response is JSON")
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
    }
}

impl Drop for McpProcess {
    fn drop(&mut self) {
        self.input.take();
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
