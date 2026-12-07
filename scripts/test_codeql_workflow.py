#!/usr/bin/env python3
"""Guard native CodeQL coverage, permissions, and required-result handling.

The actual workflow shell is exercised without invoking scanners or downloading
tools; source-scope checks retain the files behind existing security regressions.
"""

from __future__ import annotations

import itertools
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import textwrap
import tomllib
import unittest
from unittest.mock import patch

from codeql_full_javascript import (
    BATCHES, CATEGORY, ISOLATED_QUERIES, QUERY_COUNT, SHARED_BATCH_COUNT,
    assemble, query_batches, result_paths,
)
from report_codeql_full import extraction_diagnostics, results_for_upload
from test_workflow_checkout_paths import workflow_jobs


REPOSITORY = Path(__file__).resolve().parent.parent
LANGUAGES = ("rust", "javascript-typescript")
# These eight alert instances span six maintained files; none may vanish by scope.
RACE_LOCATIONS = (
    (5, "apps/rootlight-web/frontend/scripts/write-asset-manifest.mjs"),
    (6, "apps/rootlight-web/frontend/scripts/verify-installed-dependencies.mjs"),
    (7, "apps/rootlight-web/frontend/scripts/write-third-party-notices.mjs"),
    (8, "apps/rootlight-web/frontend/scripts/verify-release-assets.mjs"),
    (9, "packaging/npm/remove-cli-bridge.mjs"),
    (10, "packaging/npm/remove-cli-bridge.mjs"),
    (11, "packaging/npm/run-native.mjs"),
    (12, "packaging/npm/run-native.mjs"),
)


def _fields(text: str, indent: int) -> dict[str, str]:
    entries = re.findall(rf"(?m)^{' ' * indent}([\w-]+):([^\n]*)$", text)
    if len(entries) != len(dict(entries)):
        raise AssertionError("Duplicate workflow mapping key")
    return {key: value.split(" #", 1)[0].strip() for key, value in entries}


def _block(text: str, key: str, indent: int) -> str:
    matches = list(re.finditer(rf"(?m)^{' ' * indent}{re.escape(key)}:[^\n]*\n", text))
    if len(matches) != 1:
        raise AssertionError(f"Expected exactly one {key} block")
    lines = []
    for line in text[matches[0].end() :].splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            if len(line) - len(line.lstrip()) <= indent:
                break
        lines.append(line)
    return "\n".join(lines) + "\n"


def _steps(job: str) -> list[str]:
    starts = list(re.finditer(r"(?m)^      - (?:name|uses):", job))
    return [
        job[start.start() : starts[index + 1].start() if index + 1 < len(starts) else len(job)]
        for index, start in enumerate(starts)
    ]


def _action(job: str, name: str) -> str:
    matches = [step for step in _steps(job) if f"uses: {name}@" in step]
    if len(matches) != 1:
        raise AssertionError(f"Expected exactly one {name} action")
    return matches[0]


def _inputs(step: str) -> dict[str, str]:
    return _fields(_block(step, "with", 8), 10)


def _script(step: str) -> str:
    if _fields(step, 8).get("run") != "|":
        raise AssertionError("Expected a literal workflow shell block")
    return textwrap.dedent(_block(step, "run", 8))


def _bash(script: str) -> str:
    executable = shutil.which("bash")
    if os.name == "nt":
        # Windows' system bash is a WSL launcher; use Git Bash for native tests.
        git = shutil.which("git")
        candidate = Path(git).parent.parent / "bin/bash.exe" if git else None
        if candidate is not None and candidate.is_file():
            executable = str(candidate)
    if executable is None:
        raise AssertionError("Bash is required to execute the CodeQL gate regression")
    result = subprocess.run(
        [executable, "--noprofile", "--norc"],
        input=script,
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
        cwd=REPOSITORY,
    )
    return result.stdout


class CodeQLWorkflowTests(unittest.TestCase):
    """Check published workflow contracts without running CodeQL or GitHub APIs."""

    def setUp(self) -> None:
        self.workflow = (REPOSITORY / ".github/workflows/codeql.yml").read_text(encoding="utf-8")
        self.full = (REPOSITORY / ".github/workflows/codeql-full.yml").read_text(encoding="utf-8")
        self.source = (REPOSITORY / ".github/codeql/source.yml").read_text(encoding="utf-8")
        self.jobs = workflow_jobs(self.workflow)
        self.full_jobs = workflow_jobs(self.full)

    def test_extraction_diagnostics_group_and_deduplicate_files(self) -> None:
        def notice(kind, locations):
            return {
                "descriptor": {"id": f"rust/diagnostics/{kind}"},
                "locations": [
                    {"physicalLocation": {"artifactLocation": location}} for location in locations
                ],
            }

        crates = {"uri": "crates/rootlight-vfs/src/lib.rs"}
        upstream = {"index": 0}
        fixture = {"uri": "crates/rootlight-vfs/tests/fixtures/source.rs"}
        extracted, warned = extraction_diagnostics({
            "artifacts": [{"location": {"uri": "source-inputs/cargo/example.rs"}}],
            "invocations": [{"toolExecutionNotifications": [
                notice("successfully-extracted-files", [crates, crates, upstream]),
                notice("extraction-warnings", [fixture, upstream]),
                notice("unresolved-macro-calls", [crates]),
            ]}],
        })
        self.assertEqual(len(extracted["Maintained sources"]), 1)
        self.assertEqual(len(extracted["Upstream sources"]), 1)
        self.assertEqual(set(warned), {"Test inputs", "Upstream sources"})

    def test_complete_source_upload_preserves_all_finding_metadata(self) -> None:
        original = {
            "version": "2.1.0",
            "runs": [{
                "automationDetails": {"id": "/scope:full/language:rust"},
                "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "test/example"}]}},
                "artifacts": [{"location": {"uri": "example.rs"}}],
                "results": [{
                    "ruleId": "test/example",
                    "message": {"text": "Test finding"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "example.rs"}}}],
                    "partialFingerprints": {"primaryLocationLineHash": "test-fingerprint"},
                }],
                "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": [{"level": "warning"}]}],
            }],
        }
        submitted = deepcopy(original)
        self.assertEqual(results_for_upload(submitted), 1)
        self.assertEqual(submitted["runs"][0]["invocations"], [{"executionSuccessful": True}])
        for key in ("automationDetails", "tool", "artifacts", "results"):
            self.assertEqual(submitted["runs"][0][key], original["runs"][0][key])

    def test_required_gate_executes_the_complete_result_truth_table(self) -> None:
        gate = self.jobs["codeql-required"]
        self.assertEqual(_fields(gate, 4)["if"], "${{ always() && !cancelled() }}")
        self.assertEqual(_fields(gate, 4)["needs"], "[analyze-upload, analyze-pull-request]")
        self.assertEqual(len(_steps(gate)), 1)
        step = _steps(gate)[0]
        self.assertEqual(
            _fields(_block(step, "env", 8), 10),
            {
                "EVENT_NAME": "${{ github.event_name }}",
                "UPLOAD_RESULT": "${{ needs.analyze-upload.result }}",
                "PULL_REQUEST_RESULT": "${{ needs.analyze-pull-request.result }}",
            },
        )
        states = ("success", "failure", "cancelled", "skipped", "", "queued", "in_progress")
        cases = list(itertools.product(("push", "pull_request", "workflow_dispatch"), states, states))
        shell = "codeql_gate() {\n" + _script(step) + "\n}\n"
        for index, (event, upload, pull_request) in enumerate(cases):
            shell += (
                f"( EVENT_NAME={shlex.quote(event)}; UPLOAD_RESULT={shlex.quote(upload)}; "
                f"PULL_REQUEST_RESULT={shlex.quote(pull_request)}; codeql_gate ) >/dev/null 2>&1\n"
                f"printf '{index}:%s\\n' \"$?\"\n"
            )
        actual = _bash(shell).splitlines()
        self.assertEqual(len(actual), len(cases))
        for index, (event, upload, pull_request) in enumerate(cases):
            expected = (
                (event != "pull_request" and upload == "success" and pull_request == "skipped")
                or (event == "pull_request" and upload == "skipped" and pull_request == "success")
            )
            with self.subTest(event=event, upload=upload, pull_request=pull_request):
                ordinal, exit_code = actual[index].split(":")
                self.assertEqual(int(ordinal), index)
                self.assertEqual(int(exit_code) == 0, expected)

    def test_language_matrix_preserves_analysis_identity_and_real_tool_selection(self) -> None:
        self.assertEqual(set(self.jobs), {"analyze-upload", "analyze-pull-request", "codeql-required"})
        self.assertEqual(set(self.full_jobs), {"analyze", "javascript-database", "javascript-queries", "javascript-results", "upload"})
        expected_matrix = """\
        include:
          - language: rust
            build-mode: none
          - language: javascript-typescript
            build-mode: none
"""
        for job in (self.jobs["analyze-upload"], self.jobs["analyze-pull-request"]):
            with self.subTest(job=_fields(job, 4)["name"]):
                self.assertEqual(_block(job, "matrix", 6), expected_matrix)
                self.assertEqual(_fields(_block(job, "strategy", 4), 6)["fail-fast"], "false")
                acquisition = [step for step in _steps(job) if "Acquire authenticated scanner" in step]
                self.assertEqual(len(acquisition), 1)
                self.assertEqual(_fields(_block(acquisition[0], "env", 8), 10), {"LANGUAGE": "${{ matrix.language }}"})
                for language in LANGUAGES:
                    script = (
                        "bash() { printf '%s\\n' \"$1\" \"$2\"; }\n"
                        f"LANGUAGE={shlex.quote(language)}\nRUNNER_TEMP='/test runner temp'\n"
                        + _script(acquisition[0])
                    )
                    helper = "rust" if language == "rust" else "javascript"
                    self.assertEqual(_bash(script).splitlines(), [f"scripts/setup-codeql-{helper}.sh", "/test runner temp/codeql-tools"])
                initialization = _inputs(_action(job, "github/codeql-action/init"))
                self.assertEqual(initialization["tools"], "${{ env.CODEQL_BUNDLE }}")
                self.assertEqual(initialization["languages"], "${{ matrix.language }}")
                self.assertEqual(initialization["build-mode"], "${{ matrix.build-mode }}")

    def test_pr_jobs_have_no_write_permission_or_privileged_upload(self) -> None:
        self.assertEqual(_fields(self.workflow, 0)["permissions"], "{}")
        self.assertEqual(_fields(self.full, 0)["permissions"], "{}")
        pr = self.jobs["analyze-pull-request"]
        self.assertEqual(_fields(pr, 4)["if"], "github.event_name == 'pull_request'")
        self.assertEqual(_fields(_block(pr, "permissions", 4), 6), {"actions": "read", "contents": "read"})
        self.assertNotIn("upload-sarif", pr)
        self.assertNotIn("secrets.", pr)
        analysis = _inputs(_action(pr, "github/codeql-action/analyze"))
        self.assertEqual(analysis["upload"], "never")
        self.assertEqual(analysis["upload-database"], "false")
        job = self.jobs["analyze-upload"]
        self.assertEqual(_fields(job, 4)["if"], "github.event_name != 'pull_request'")
        self.assertEqual(_fields(_block(job, "permissions", 4), 6), {"actions": "read", "contents": "read", "security-events": "write"})
        self.assertEqual(_fields(_block(self.full_jobs["analyze"], "permissions", 4), 6), {"actions": "read", "contents": "read", "security-events": "read"})
        for key in ("javascript-database", "javascript-queries", "javascript-results"):
            permissions = _fields(_block(self.full_jobs[key], "permissions", 4), 6)
            self.assertEqual(set(permissions.values()), {"read"})
        upload = self.full_jobs["upload"]
        self.assertEqual(_fields(upload, 4)["if"], "always() && !cancelled() && github.event_name != 'pull_request'")
        self.assertEqual(_fields(_block(upload, "permissions", 4), 6), {"actions": "read", "contents": "read", "security-events": "write"})
        self.assertNotIn("continue-on-error:", self.workflow + self.full)

    def test_successful_sarif_is_retained_before_same_identity_processed_upload(self) -> None:
        for job, upload_job, category in (
            (self.jobs["analyze-upload"], self.jobs["analyze-upload"], "/language:${{ matrix.language }}"),
            (self.full_jobs["analyze"], self.full_jobs["upload"], "/scope:full/language:${{ matrix.language }}"),
        ):
            analysis = _action(job, "github/codeql-action/analyze")
            retained = _action(job, "actions/upload-artifact")
            upload = _action(upload_job, "github/codeql-action/upload-sarif")
            self.assertLess(job.index(analysis), job.index(retained))
            if job == upload_job:
                self.assertLess(job.index(retained), job.index(upload))
                upload_path = _inputs(analysis)["output"]
            else:
                self.assertEqual(_fields(upload_job, 4)["needs"], "[analyze, javascript-results]")
                download = _action(upload_job, "actions/download-artifact")
                self.assertLess(upload_job.index(download), upload_job.index(upload))
                self.assertEqual(_inputs(download)["digest-mismatch"], "error")
                self.assertIn("scripts/resolve_workflow_artifacts.py", upload_job)
                self.assertIn("--prepare-upload", upload_job)
                upload_path = "${{ runner.temp }}/codeql-upload"
            for step in (analysis, retained, upload):
                self.assertNotIn("if", _fields(step, 8))
            self.assertEqual(_inputs(analysis)["upload"], "never")
            self.assertEqual(_inputs(analysis)["upload-database"], "false")
            analysis_category = category if job == upload_job else "/scope:full/language:rust"
            self.assertEqual(_inputs(analysis)["category"], analysis_category)
            self.assertEqual(_inputs(retained)["if-no-files-found"], "error")
            self.assertEqual(_inputs(retained)["path"], _inputs(analysis)["output"] + "/*.sarif")
            self.assertIn("${{ github.run_attempt }}", _inputs(retained)["name"])
            self.assertEqual(_inputs(upload), {"sarif_file": upload_path, "category": category, "sha": "${{ github.sha }}", "ref": "${{ github.ref }}", "wait-for-processing": "true"})

    def test_maintained_scope_keeps_alert_files_tests_and_local_dependency_patches(self) -> None:
        self.assertEqual(set(_fields(self.source, 0)), {"name", "queries", "paths-ignore"})
        self.assertEqual(_block(self.source, "queries", 0).strip(), "- uses: security-extended")
        exclusions = []
        for line in _block(self.source, "paths-ignore", 0).splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            match = re.fullmatch(r"  - ([a-zA-Z0-9_./-]+)", line)
            self.assertIsNotNone(match, "Source exclusions must remain explicit directory roots")
            exclusions.append(match[1])
        self.assertEqual(set(exclusions), {"source-inputs/cargo", "source-inputs/producer-dependencies", "source-inputs/producers", "target", "apps/rootlight-web/frontend/node_modules", "apps/rootlight-web/frontend/dist"})
        retained = [path for _, path in RACE_LOCATIONS]
        for prefix in ("source-inputs/producer-security", "third_party"):
            paths = [p.relative_to(REPOSITORY).as_posix() for p in (REPOSITORY / prefix).rglob("*") if p.is_file() and (p.suffix == ".rs" or p.name == "grammar.js")]
            self.assertTrue(paths, f"Missing real maintained dependency witnesses: {prefix}")
            retained.extend(paths)
        for path in retained:
            with self.subTest(path=path):
                self.assertTrue((REPOSITORY / path).is_file())
                self.assertFalse(any(path == prefix or path.startswith(prefix + "/") for prefix in exclusions))
        for prefix in ("apps", "crates", "packaging", "scripts", "tests", "xtask", "fuzz"):
            self.assertFalse(any(prefix == excluded or prefix.startswith(excluded + "/") for excluded in exclusions))
        for job in (self.jobs["analyze-upload"], self.jobs["analyze-pull-request"]):
            self.assertEqual(
                _inputs(_action(job, "github/codeql-action/init")),
                {
                    "tools": "${{ env.CODEQL_BUNDLE }}",
                    "languages": "${{ matrix.language }}",
                    "build-mode": "${{ matrix.build-mode }}",
                    "config-file": ".github/codeql/source.yml",
                },
            )

    def test_complete_weekly_analysis_is_independent_and_unfiltered(self) -> None:
        full_events = _fields(_block(self.full, "on", 0), 2)
        self.assertEqual(set(full_events), {"schedule", "workflow_dispatch"})
        self.assertRegex(_block(self.full, "schedule", 2), r"(?m)^    - cron: [\"'][0-9]+ [0-9]+ \* \* [0-6][\"']$")
        self.assertEqual(set(_fields(_block(self.workflow, "on", 0), 2)), {"push", "pull_request", "workflow_dispatch"})
        main_concurrency = _fields(_block(self.workflow, "concurrency", 0), 2)
        full_concurrency = _fields(_block(self.full, "concurrency", 0), 2)
        self.assertNotEqual(main_concurrency["group"], full_concurrency["group"])
        self.assertEqual(main_concurrency["cancel-in-progress"], "true")
        self.assertEqual(full_concurrency["cancel-in-progress"], "false")
        initialization = _inputs(_action(self.full_jobs["analyze"], "github/codeql-action/init"))
        self.assertEqual(initialization, {"tools": "${{ env.CODEQL_BUNDLE }}", "languages": "rust", "build-mode": "none", "queries": "security-extended"})
        full_js = (REPOSITORY / ".github/codeql/full-javascript.yml").read_text(encoding="utf-8")
        self.assertEqual(set(_fields(full_js, 0)), {"name", "queries"})
        self.assertEqual(_block(full_js, "queries", 0).strip(), "- uses: security-extended")
        for forbidden in ("paths:", "paths-ignore:", "query-filters:", "disable-default-queries:"):
            self.assertNotIn(forbidden, self.full + full_js)

    def test_javascript_batching_uses_one_complete_database_and_one_analysis(self) -> None:
        database = self.full_jobs["javascript-database"]
        workers = self.full_jobs["javascript-queries"]
        collector = self.full_jobs["javascript-results"]
        self.assertIn('--source-root="$GITHUB_WORKSPACE"', database)
        self.assertIn('database bundle --include-diagnostics --include-temp', database)
        self.assertNotIn("sparse-checkout", database)
        self.assertEqual(_fields(workers, 4)["needs"], "[javascript-database]")
        self.assertEqual(_fields(collector, 4)["needs"], "[javascript-database, javascript-queries]")
        self.assertEqual(_fields(_block(workers, "matrix", 6), 8)["batch"], str(list(BATCHES)))
        routing = _fields(workers, 4)["runs-on"]
        arm = re.fullmatch(
            r"\$\{\{ contains\(fromJSON\('(\[[0-9, ]+\])'\), matrix.batch\)"
            r" && 'ubuntu-24.04-arm' \|\| 'ubuntu-24.04' \}\}",
            routing,
        )
        self.assertIsNotNone(arm)
        self.assertEqual([ISOLATED_QUERIES[index - SHARED_BATCH_COUNT] for index in json.loads(arm[1])], [
            "Performance/PolynomialReDoS.ql",
            "Security/CWE-078/UnsafeShellCommandConstruction.ql",
            "Security/CWE-094/UnsafeCodeConstruction.ql",
            "Security/CWE-915/PrototypePollutingAssignment.ql",
        ])
        self.assertIn('evaluate --batch "$BATCH" --ram=14500', workers)
        self.assertIn(f"for batch in {{{BATCHES[0]}..{BATCHES[-1]}}}; do", collector)
        database_id = "${{ needs.javascript-database.outputs.artifact-id }}"
        for job in (workers, collector):
            self.assertIn('scripts/setup-codeql-javascript.sh "$RUNNER_TEMP/codeql-tools"', job)
            downloads = [_inputs(step) for step in _steps(job) if "uses: actions/download-artifact@" in step]
            self.assertEqual(downloads[0]["artifact-ids"], database_id)
            self.assertTrue(all(step["digest-mismatch"] == "error" for step in downloads))
            self.assertIn(f"DATABASE_ARTIFACT: {database_id}", job)
        self.assertEqual(_fields(collector, 4)["name"], "full source analysis / javascript-typescript")
        retained = _inputs(_action(collector, "actions/upload-artifact"))
        self.assertEqual(retained["path"], "${{ runner.temp }}/codeql-results/*.sarif")
        self.assertTrue(retained["name"].startswith("codeql-full-javascript-typescript-"))
        self.assertEqual(CATEGORY, "/scope:full/language:javascript-typescript")

    def test_javascript_batch_membership_is_independent_of_resolution_order(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scanner = Path(directory) / "codeql"
            pack = scanner.parent / "qlpacks" / "codeql" / "javascript-queries" / "test-version"
            suites = pack / "codeql-suites"
            suites.mkdir(parents=True)
            (suites / "javascript-security-extended.qls").touch()
            remaining = QUERY_COUNT - len(ISOLATED_QUERIES)
            paths = [str(pack / "Security" / f"query-{index:03d}.ql") for index in range(remaining)]
            paths.extend(str(pack / name) for name in ISOLATED_QUERIES)
            rotated = paths[1:] + paths[:1]
            with patch(
                "codeql_full_javascript.subprocess.check_output",
                side_effect=[json.dumps(order) for order in (paths, rotated, paths[::-1])],
            ):
                expected = query_batches(scanner)
                self.assertEqual(list(map(list, query_batches(scanner))), list(map(list, expected)))
                self.assertEqual(list(map(list, query_batches(scanner))), list(map(list, expected)))
            assigned = [str(query) for batch in expected for query in batch]
            self.assertCountEqual(assigned, paths)
            self.assertEqual(len(set(assigned)), QUERY_COUNT)
            for batch, name in zip(expected[SHARED_BATCH_COUNT:], ISOLATED_QUERIES, strict=True):
                self.assertEqual(list(batch), [pack / name])

    def test_javascript_batch_inputs_reject_missing_results_or_foreign_database(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root / "batches"
            inputs.mkdir()
            one_bin = Path("query.bqrs")
            manifests = [dict.fromkeys([Path("query.ql")], one_bin)] * len(BATCHES)
            with patch("codeql_full_javascript.query_batches", return_value=manifests):
                with self.assertRaisesRegex(ValueError, "missing complete-source query batches"):
                    assemble(Path("codeql"), root, inputs, "123", root / "missing.sarif")
                shard = inputs / "first"
                shard.mkdir()
                (shard / "origin.json").write_text('{"batch":0,"database_artifact":"456"}', encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "different database artifact"):
                    assemble(Path("codeql"), root, inputs, "123", root / "foreign.sarif")
            results = shard / "results"
            results.mkdir()
            (results / one_bin).touch()
            with self.assertRaisesRegex(ValueError, "incomplete or unexpected"):
                result_paths(results, {one_bin})
            run_info = Path("run-info-20261206.100432.114.yml")
            (results / run_info).touch()
            self.assertEqual(result_paths(results, {one_bin}), {one_bin, run_info})
            with self.assertRaisesRegex(ValueError, "incomplete or unexpected"):
                result_paths(results, {one_bin, Path("missing.bqrs")})

    def test_scanner_archives_and_actions_are_immutable_and_policy_authorized(self) -> None:
        policy = tomllib.loads((REPOSITORY / "policy/github-actions.toml").read_text(encoding="utf-8"))
        pins = {entry["repository"]: entry["commit"] for entry in policy["actions"]}
        for action, revision in re.findall(r"uses: ([\w/-]+)@([^\s]+)", self.workflow + self.full):
            self.assertRegex(revision, r"^[0-9a-f]{40}$")
            self.assertEqual(pins[action], revision)
        for language in ("rust", "javascript"):
            helper = (REPOSITORY / f"scripts/setup-codeql-{language}.sh").read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", helper)
            self.assertRegex(helper, rf"https://github.com/github/codeql-action/releases/download/codeql-bundle-v[0-9.]+/codeql-bundle-{language}-linux64.tar.zst")
            self.assertIn('"$archive" | sha256sum --check --strict', helper)
            if language == "rust":
                self.assertRegex(helper, r"'[0-9a-f]{64}' \"\$archive\"")
            self.assertLess(helper.index("sha256sum --check --strict"), helper.index("tar --extract"))
            self.assertLess(helper.index("tar --extract"), helper.index('>> "$GITHUB_ENV"'))
        for workflow, job, condition in (
            ("codeql.yml", "analyze-upload", "github.event_name != 'pull_request'"),
            ("codeql-full.yml", "upload", "always() && !cancelled() && github.event_name != 'pull_request'"),
        ):
            writes = [entry for entry in policy["write_permission_jobs"] if entry["workflow"] == f".github/workflows/{workflow}"]
            self.assertEqual(writes, [{"workflow": f".github/workflows/{workflow}", "job": job, "condition": condition, "permissions": ["actions=read", "contents=read", "security-events=write"]}])

    def test_javascript_scanner_uses_the_pinned_release_for_each_native_runner(self) -> None:
        release = "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.2"
        for arch, archive, digest in (
            (
                "x86_64", "codeql-bundle-javascript-linux64.tar.zst",
                "c85010379fa10172b7a59c6689171cbfe692bcd1a2ab92cdc902e83c375deab5",
            ),
            (
                "aarch64", "codeql-bundle-linux-arm64.tar.zst",
                "05edcc33992b383aa8daeea1c45e7b3192a95ff4a63883563b41ead6386f7d89",
            ),
        ):
            with self.subTest(arch=arch):
                script = (
                    f"uname() {{ printf '%s\\n' {shlex.quote(arch)}; }}\n"
                    "mkdir() { :; }\n"
                    "curl() { for argument in \"$@\"; do "
                    "if [[ $argument == https:* ]]; then printf '%s\\n' \"$argument\"; fi; done; }\n"
                    "sha256sum() { read -r digest file; printf '%s\\n' \"$digest\"; }\n"
                    "tar() { printf 'verified before extraction\\n'; exit 0; }\n"
                    "source scripts/setup-codeql-javascript.sh /test/scanner\n"
                )
                self.assertEqual(_bash(script).splitlines(), [f"{release}/{archive}", digest, "verified before extraction"])

    def test_quick_ci_executes_this_contract_suite(self) -> None:
        ci = (REPOSITORY / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        quick = workflow_jobs(ci)["quick"]
        contracts = [step for step in _steps(quick) if "- name: Check workflow and release contracts\n" in step]
        self.assertEqual(len(contracts), 1)
        self.assertEqual(_script(contracts[0]).splitlines().count("python -B scripts/test_codeql_workflow.py"), 1)


if __name__ == "__main__":
    unittest.main()
