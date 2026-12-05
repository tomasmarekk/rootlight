#!/usr/bin/env python3
"""Verify producer identity, retry behavior, and artifact validation."""

import unittest

from orchestrate_release import ReleaseGateError
from resolve_workflow_artifacts import select_artifacts

REVISION = "a" * 40
HEAD = "b" * 40
RUN = 43


class ArtifactSelectionTests(unittest.TestCase):
    def setUp(self):
        self.jobs = [
            {"name": name, "status": "completed", "conclusion": "success",
             "head_sha": HEAD, "run_attempt": attempt}
            for name, attempt in (("linux", 1), ("macos-x86_64", 2))
        ]
        self.artifacts = [
            {"name": f"example-{name}-{REVISION}-{RUN}-{attempt}", "id": identity,
             "expired": False, "digest": "sha256:" + "c" * 64,
             "workflow_run": {"id": RUN, "head_sha": HEAD}}
            for name, attempt, identity in (("linux", 1, 21), ("macos-x86_64", 1, 22), ("macos-x86_64", 2, 23))
        ]
        self.specs = ["linux|example-linux", "macos-x86_64|example-macos-x86_64"]

    def test_partial_retry_uses_the_two_successful_producer_attempts(self):
        jobs = self.jobs + [self.jobs[1] | {"run_attempt": 1}]
        selected = select_artifacts(jobs, self.artifacts, RUN, HEAD, REVISION, self.specs)
        self.assertEqual([(item["id"], item["producer_attempt"]) for item in selected], [(21, 1), (23, 2)])
        self.assertTrue(all(item["sha256"] == "c" * 64 for item in selected))

    def test_missing_stale_or_ambiguous_platform_artifacts_fail(self):
        for records in (
            self.artifacts[:-1],
            self.artifacts + self.artifacts[-1:],
            *(
                self.artifacts[:-1] + [self.artifacts[-1] | change]
                for change in (
                    {"expired": True}, {"digest": None},
                    {"workflow_run": {"id": RUN, "head_sha": "f" * 40}},
                    {"workflow_run": {"id": RUN + 1, "head_sha": HEAD}},
                )
            ),
        ):
            with self.subTest(records=records), self.assertRaises(ReleaseGateError):
                select_artifacts(self.jobs, records, RUN, HEAD, REVISION, self.specs)
        with self.assertRaises(ReleaseGateError):
            select_artifacts(self.jobs, self.artifacts, RUN, HEAD, "f" * 40, self.specs)

    def test_signing_requires_one_complete_attempt(self):
        with self.assertRaisesRegex(ReleaseGateError, "re-run all candidate jobs"):
            select_artifacts(self.jobs, self.artifacts, RUN, HEAD, REVISION, self.specs, same_attempt=2)

    def test_latest_failed_producer_does_not_fall_back_to_old_success(self):
        jobs = self.jobs + [self.jobs[1] | {"run_attempt": 3, "conclusion": "failure"}]
        with self.assertRaisesRegex(ReleaseGateError, "producer did not succeed"):
            select_artifacts(jobs, self.artifacts, RUN, HEAD, REVISION, self.specs)


if __name__ == "__main__":
    unittest.main()
