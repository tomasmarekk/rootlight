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
import textwrap
import unittest

from run_intel_service_tests import SERVICE_TESTS, run_service_tests, test_filters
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

    def test_intel_partition_retains_workspace_docs_and_requires_each_service_test(self) -> None:
        workflow = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        jobs = workflow_jobs(workflow)
        self.assertIn("intel-service", required_jobs(workflow, "ci-required"))
        self.assertIn("python -B scripts/run_intel_service_tests.py workspace", jobs["platform"])
        self.assertIn("python -B scripts/run_intel_service_tests.py service", jobs["intel-service"])
        self.assertIn("runs-on: macos-15-intel", jobs["intel-service"])
        selected, remaining = test_filters()
        self.assertEqual(selected, ["--exact", *SERVICE_TESTS])
        self.assertEqual(remaining[0], "--exact")
        self.assertEqual(remaining[1::2], ["--skip"] * len(SERVICE_TESTS))
        self.assertEqual(tuple(remaining[2::2]), SERVICE_TESTS)
        lines = "\n".join(f"test {name} ... ok" for name in SERVICE_TESTS)
        with redirect_stdout(StringIO()):
            run_service_tests([sys.executable, "-B", "-c", f"print({lines!r})"])
            with self.assertRaisesRegex(ValueError, "did not all run successfully"):
                partial = lines.rsplit("\n", 1)[0]
                run_service_tests([sys.executable, "-B", "-c", f"print({partial!r})"])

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
