#!/usr/bin/env python3
"""Verify required workflow coverage and repository test script admission."""

from __future__ import annotations

from contextlib import redirect_stdout
import fnmatch
from io import StringIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import textwrap
import unittest
from unittest.mock import patch

from run_workspace_service_tests import is_service_unit_test, run_partition, run_test
from test_workflow_checkout_paths import workflow_jobs

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def required_jobs(workflow: str, aggregate: str) -> set[str]:
    jobs = workflow_jobs(workflow)
    declared = set(jobs) - {aggregate}
    match = re.search(r"(?m)^    needs: \[([^\n]+)\]$", jobs[aggregate])
    if match is None:
        raise ValueError(f"{aggregate} has no explicit required dependency list")
    needs = [field.strip() for field in match[1].split(",")]
    if set(needs) != declared or len(needs) != len(declared):
        raise ValueError(f"{aggregate} dependencies differ from its required jobs")
    return declared


class WorkflowQualityTests(unittest.TestCase):
    def test_candidate_upload_selects_only_release_files(self) -> None:
        jobs = workflow_jobs((WORKFLOWS / "release-candidate.yml").read_text(encoding="utf-8"))
        upload = jobs["release-package-candidate"].split("name: Upload immutable release candidate\n", 1)[1]
        upload, diagnostics = upload.split("name: Retain installed MCP diagnostics\n", 1)
        paths = re.search(r"(?m)^          path: \|\n((?:            [^\n]+\n)+)", upload)
        self.assertIsNotNone(paths)
        version, target = "1.2.3", "x86_64-apple-darwin"
        archive = f"rootlight-{version}-{target}.zip"
        expected = {
            archive, f"{archive}.sha256", f"{archive}.blake3",
            f"{target}.candidate.json", f"{target}.lifecycle.json", f"{target}.web-smoke.json",
        }
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "artifacts/release-candidate-first"
            evidence = stage / f"{target}.lifecycle.mcp-vertical"
            evidence.mkdir(parents=True)
            (evidence / "transcript.json").touch()
            for name in expected | {"unexpected.json", "other.zip"}:
                (stage / name).touch()
            selected = {
                path.relative_to(stage).as_posix()
                for pattern in paths.group(1).splitlines()
                for path in root.glob(pattern.strip().replace("${{ inputs.release_version }}", version)
                                      .replace("${{ matrix.target }}", target))
            }
            self.assertEqual(selected, expected)
            self.assertIn(f"path: {evidence.relative_to(root).as_posix()}\n",
                          diagnostics.replace("${{ matrix.target }}", target))

    def test_required_jobs_match_the_workflow_and_fail_closed(self) -> None:
        for filename, aggregate in (
            ("ci.yml", "ci-required"),
            ("release-candidate.yml", "release-candidate-required"),
        ):
            with self.subTest(workflow=filename):
                workflow = (WORKFLOWS / filename).read_text(encoding="utf-8")
                declared = required_jobs(workflow, aggregate)
                unlisted = workflow.replace("jobs:\n", "jobs:\n  unlisted:\n    runs-on: ubuntu-24.04\n", 1)
                with self.assertRaises(ValueError):
                    required_jobs(unlisted, aggregate)

                block = workflow_jobs(workflow)[aggregate]
                code = textwrap.dedent(block.split("python - <<'PY'\n", 1)[1].split("\n          PY", 1)[0])
                for state in ("success", "failure", "cancelled", "skipped", "missing"):
                    results = {job: {"result": "success"} for job in sorted(declared)}
                    results[min(declared)] = {"result": state}
                    if state == "missing":
                        results.clear()
                    result = subprocess.run(
                        [sys.executable, "-B", "-c", code],
                        env=os.environ | {"NEEDS_JSON": json.dumps(results)},
                        capture_output=True,
                        check=False,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode == 0, state == "success", result.stderr)

    def test_consumers_use_the_immutable_web_producer_output(self) -> None:
        for filename, producer, consumers in (
            ("ci.yml", "web-build", ("web-e2e", "supply-chain", "installed-package")),
            ("release-candidate.yml", "web-release-assets", ("release-package-candidate", "supply-chain", "release-signing")),
        ):
            jobs = workflow_jobs((WORKFLOWS / filename).read_text(encoding="utf-8"))
            self.assertIn("steps.web-upload.outputs.artifact-id", jobs[producer])
            self.assertIn("steps.web-upload.outputs.artifact-digest", jobs[producer])
            for consumer in consumers:
                with self.subTest(workflow=filename, consumer=consumer):
                    self.assertIn(f"needs.{producer}.outputs.artifact-id", jobs[consumer])
                    self.assertIn("digest-mismatch: error", jobs[consumer])

    def test_ci_and_candidate_use_the_same_executable_dependency_audits(self) -> None:
        for filename, web_job in (
            ("ci.yml", "web-build"),
            ("release-candidate.yml", "web-release-assets"),
        ):
            jobs = workflow_jobs((WORKFLOWS / filename).read_text(encoding="utf-8"))
            for mode in ("acquire", "verify"):
                self.assertIn(f"bash scripts/check-dependency-audits.sh {mode}", jobs["supply-chain"])
            self.assertIn("scripts/audit_npm_dependencies.py --project", jobs[web_job])
            self.assertIn("rootlight-vfs", jobs["unsafe-inventory-windows"])

    def test_platform_checks_preserve_scale_admission_before_large_builds(self) -> None:
        jobs = workflow_jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
        test = "workspace_scale::tests::one_repository_exercises_durable_restart_and_isolation"
        self.assertIn(test, jobs["fast"])
        platform = jobs["platform"]
        self.assertLess(platform.index(test), platform.index("cargo test --workspace --all-features"))
        self.assertIn("-- --ignored --exact --test-threads=1", platform)

    def test_release_performance_checks_can_report_independent_failures(self) -> None:
        jobs = workflow_jobs((WORKFLOWS / "release-candidate.yml").read_text(encoding="utf-8"))
        performance = jobs["release-performance"]
        build, daemon = performance.split("name: Verify daemon recovery latency", 1)
        daemon, tools = daemon.split("name: Verify cold, warm, scale, truncation, reliability, and resources", 1)
        tools, evidence = tools.split("name: Upload native release performance evidence", 1)
        self.assertIn("id: release-binaries", build)
        for step in (daemon, tools):
            self.assertIn("!cancelled() && steps.release-binaries.outcome == 'success'", step)
            self.assertNotIn("continue-on-error", step)
        self.assertIn("id: tool-performance", tools)
        passing, blocked = evidence.split("name: Retain blocked tool performance measurements", 1)
        self.assertIn("steps.tool-performance.outcome == 'success'", passing)
        self.assertIn("steps.tool-performance.outcome == 'failure'", blocked)
        self.assertIn("rootlight-blocked-performance-", blocked)
        self.assertIn("path: artifacts/performance/${{ matrix.target }}.json", blocked)
        self.assertIn("needs: [prepare, unsafe-inventory-linux]", jobs["unsafe-inventory-macos"])
        self.assertIn("needs.prepare.result == 'success'", jobs["unsafe-inventory-macos"])

    def test_platform_releases_the_completed_grammar_target_before_linking_xtask(self) -> None:
        jobs = workflow_jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
        platform = jobs["platform"]
        target = "--manifest-path tests/native-grammars/Cargo.toml --target-dir target/native-grammars"
        build = platform.index(f"cargo test {target} --locked")
        clean = platform.index(f"cargo clean {target} --locked")
        link = platform.index("cargo run --locked --quiet --package xtask -- architecture-check")
        self.assertLess(build, clean)
        self.assertLess(clean, link)

    def test_platform_cache_publishes_only_on_the_intel_mac(self) -> None:
        jobs = workflow_jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
        platform = jobs["platform"]
        intel = platform.split("name: Restore exact Intel Mac platform build inputs", 1)[1]
        intel, arm = intel.split("name: Restore exact Apple Silicon platform build inputs", 1)
        arm = arm.split("name: Restore exact Windows platform build inputs", 1)[0]
        self.assertIn("if: matrix.os == 'macos-15-intel'", intel)
        self.assertIn("uses: actions/cache@", intel)
        self.assertIn("if: matrix.os == 'macos-15'", arm)
        self.assertIn("uses: actions/cache/restore@", arm)
        self.assertNotIn("uses: actions/cache@", arm)

    def test_both_windows_and_intel_partitions_are_required(self) -> None:
        workflow = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        jobs = workflow_jobs(workflow)
        self.assertLessEqual({"platform", "platform-service"}, required_jobs(workflow, "ci-required"))
        platform, service = jobs["platform"], jobs["platform-service"]
        full, partition = platform.split("name: Test partitioned workspace and documentation", 1)
        self.assertIn("if: matrix.os != 'macos-15-intel' && matrix.os != 'windows-2025'", full)
        self.assertIn("cargo test --workspace --all-features --locked", full)
        self.assertIn("if: matrix.os == 'macos-15-intel' || matrix.os == 'windows-2025'", partition)
        self.assertIn("python -B scripts/run_workspace_service_tests.py workspace", partition)
        self.assertIn("python -B scripts/run_workspace_service_tests.py service", service)
        self.assertIn("runs-on: ${{ matrix.os }}", service)
        self.assertIn("os: [macos-15-intel, windows-2025]", service)
        self.assertIn("fail-fast: false", service)
        self.assertNotIn("uses: actions/cache@", service)
        cache_marker = "name: Restore exact Windows platform build inputs"
        platform_cache = platform.split(cache_marker, 1)[1].split("\n      - name:", 1)[0]
        service_cache = service.split(cache_marker, 1)[1].split("\n      - name:", 1)[0]
        self.assertIn("'.cargo/config.toml'", platform_cache)
        self.assertEqual(platform_cache, service_cache)

    def test_ci_can_recover_verification_with_a_manual_run(self) -> None:
        workflow = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        triggers, _ = workflow.split("\npermissions:", 1)
        self.assertIn("\n  push:\n    branches: [main]\n", triggers)
        self.assertIn("\n  pull_request:\n", triggers)
        self.assertIn("\n  workflow_dispatch:\n", triggers)
        required_jobs(workflow, "ci-required")

    def test_partitions_keep_default_example_builds_and_native_doctests(self) -> None:
        cargo_test = ["test", "--workspace", "--all-features", "--locked", "--offline"]
        for partition, target in (("workspace", "--tests"), ("service", "--lib")):
            with (
                self.subTest(partition=partition),
                patch.dict(os.environ, {"CARGO_NET_OFFLINE": "true"}),
                patch("run_workspace_service_tests.subprocess.check_output", return_value="host: x86_64-pc-windows-msvc\n"),
                patch("run_workspace_service_tests.subprocess.run") as cargo,
                patch.object(Path, "is_file", return_value=True),
            ):
                run_partition(partition)
                commands = []
                for call in cargo.call_args_list:
                    [command] = call.args
                    self.assertTrue(call.kwargs["check"])
                    if command[:2] == ["cargo", "--config"]:
                        self.assertTrue(command[2].startswith("target.x86_64-pc-windows-msvc.runner="))
                        command = command[:2] + command[3:]
                    commands.append(command)
                configured = ["cargo", "--config", *cargo_test, target]
                expected = (["cargo", *cargo_test, "--no-run"], configured, ["cargo", *cargo_test, "--doc"])
                self.assertEqual(commands, list(expected) if partition == "workspace" else [configured])

    def test_partitions_route_only_the_service_unit_binary(self) -> None:
        service = Path("rootlight_service-01ab")
        integration = Path("service_integration-02cd")
        self.assertTrue(is_service_unit_test("rootlight-service", service))
        self.assertTrue(is_service_unit_test("rootlight-service", service.with_suffix(".exe")))
        self.assertFalse(is_service_unit_test("another-crate", service))
        self.assertFalse(is_service_unit_test("rootlight-service", integration))
        self.assertFalse(is_service_unit_test("rootlight-service", Path("rust_out")))

        for partition, expected in (("service", service), ("workspace", integration)):
            with (
                self.subTest(partition=partition),
                patch.dict(os.environ, {"CARGO_PKG_NAME": "rootlight-service"}),
                patch("run_workspace_service_tests.subprocess.check_output", return_value="tests::one: test\n"),
                patch("run_workspace_service_tests.subprocess.call", return_value=7) as execute,
                patch.object(Path, "open", unittest.mock.mock_open()) as record,
                redirect_stdout(StringIO()),
            ):
                for executable in (service, integration):
                    result = run_test(partition, Path("inventory.json"), executable, ["--quiet"])
                    self.assertEqual(result, 7 if executable == expected else 0)
                record.assert_called_once_with("x", encoding="utf-8")
                execute.assert_called_once_with([expected, "--quiet"])

    def test_both_offline_partitions_restore_the_exact_archive_and_empty_caches(self) -> None:
        workflow = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        jobs = workflow_jobs(workflow)
        self.assertLessEqual({"offline-source-bundle", "offline"}, required_jobs(workflow, "ci-required"))
        self.assertIn("steps.bundle.outputs.artifact-id", jobs["offline-source-bundle"])
        offline = jobs["offline"]
        self.assertIn("needs: [offline-source-bundle]", offline)
        self.assertIn("partition: [workspace, service]", offline)
        self.assertIn("needs.offline-source-bundle.outputs.artifact-id", offline)
        self.assertIn("digest-mismatch: error", offline)
        self.assertIn('mkdir "$RUNNER_TEMP/rootlight-empty-cargo" "$RUNNER_TEMP/rootlight-empty-target"', offline)
        self.assertIn('bash scripts/run-in-network-namespace.sh scripts/run-offline-tests.sh "$PARTITION"', offline)

    def test_long_platform_and_source_jobs_can_acquire_runners_before_native_evidence(self) -> None:
        jobs = workflow_jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
        for job in ("fast", "platform", "platform-service", "web-build", "offline-source-bundle"):
            self.assertNotRegex(jobs[job], r"(?m)^    needs:")
        for job in ("native-integration", "durability-platform", "unsafe-inventory-macos", "adapter-isolation"):
            self.assertIn("\n    needs: [quick]\n    if: ${{ !cancelled() }}\n", jobs[job])

    def test_native_integration_keeps_both_checks_on_all_four_platforms(self) -> None:
        workflow = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("native-integration", required_jobs(workflow, "ci-required"))
        job = workflow_jobs(workflow)["native-integration"]
        self.assertIn("os: [ubuntu-24.04, windows-2025, macos-15, macos-15-intel]", job)
        lifecycle, vertical = job.split("name: Run vertical-slice integration check", 1)
        self.assertIn("cargo build --locked --package rootlight --package rootlight-daemon --package xtask", lifecycle)
        self.assertIn("daemon-lifecycle-check --bin-dir target/debug", lifecycle)
        self.assertIn("if: ${{ !cancelled() && steps.integration-cache.outcome == 'success' }}", vertical)
        self.assertIn("cargo build --locked --package rootlight-daemon --package rootlight-mcp --package xtask", vertical)
        self.assertIn("mcp-vertical-check --bin-dir target/debug", vertical)
        self.assertIn("-- --ignored --exact startup_fixture_recovers_a_complete_catalog", vertical)
        self.assertIn("if: failure() && steps.vertical-slice.outcome == 'failure'", vertical)

    def test_ci_declares_every_python_test_script(self) -> None:
        workflows = [p.read_text(encoding="utf-8") for p in WORKFLOWS.glob("*.yml")]
        invoked_shell_scripts = set(re.findall(r"\bscripts/[-\w]+\.sh", "\n".join(workflows)))
        for name in sorted(invoked_shell_scripts):
            workflows.append((ROOT / name).read_text(encoding="utf-8"))
        commands = "\n".join(line for text in workflows for line in text.splitlines() if not line.lstrip().startswith("#"))
        direct = set(re.findall(r"\bscripts/(test[-\w]+\.py)\b", commands))
        discovery = re.findall(r"unittest discover -s scripts -p '([^']+)'", commands)
        missing = {
            path.name for path in (ROOT / "scripts").glob("test*.py")
            if path.name not in direct and not any(fnmatch.fnmatchcase(path.name, pattern) for pattern in discovery)
        }
        self.assertEqual(missing, set(), "wire new Python test suites into their owning workflow")


if __name__ == "__main__":
    unittest.main()
