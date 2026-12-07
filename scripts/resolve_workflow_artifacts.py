#!/usr/bin/env python3
"""Select immutable artifacts from the latest successful producer jobs."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys

from orchestrate_release import (
    REPOSITORY_PATTERN, SOURCE_REVISION_PATTERN, ReleaseGateError, gh_json, validated_run_id,
)

DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
RELEASE_TARGETS = (
    "aarch64-apple-darwin", "aarch64-unknown-linux-gnu", "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu",
)


def producer_execution(candidates):
    ordered = sorted(candidates, key=lambda job: validated_run_id(str(job.get("run_attempt"))), reverse=True)
    execution_fields = ("head_sha", "status", "conclusion", "runner_id", "started_at", "completed_at", "steps")
    for index, job in enumerate(ordered):
        previous = ordered[index + 1] if index + 1 < len(ordered) else None
        if previous is not None and job.get("run_attempt") == previous.get("run_attempt"):
            raise ReleaseGateError(f"expected exactly one current producer for {job.get('name')}")
        created_at = job.get("created_at")
        completed_at = job.get("completed_at")
        if not (isinstance(created_at, str) and isinstance(completed_at, str) and completed_at < created_at):
            return job
        # GitHub copies completed jobs forward on partial retries, including their original execution timestamps.
        if (
            previous is None or not job.get("runner_id") or not job.get("started_at") or not job.get("steps")
            or any(job.get(field) != previous.get(field) for field in execution_fields)
        ):
            raise ReleaseGateError(f"cannot verify the retained producer execution for {job.get('name')}")
    raise ReleaseGateError("producer execution is missing")


def select_artifacts(jobs, artifacts, run_id, run_head, revision, specs, same_attempt=None):
    results = []
    for spec in specs:
        job_name, separator, base = spec.partition("|")
        if not separator or not job_name or re.fullmatch(r"[a-z0-9_-]+", base) is None:
            raise ReleaseGateError("invalid producer job and artifact specification")
        candidates = [job for job in jobs if job.get("name") == job_name]
        if not candidates:
            raise ReleaseGateError(f"producer is missing: {job_name}")
        job = producer_execution(candidates)
        attempt = validated_run_id(str(job.get("run_attempt")))
        if (
            job.get("head_sha") != run_head
            or job.get("status") != "completed"
            or job.get("conclusion") != "success"
        ):
            raise ReleaseGateError(f"producer did not succeed for the selected revision: {job_name}")
        if same_attempt is not None and attempt != same_attempt:
            raise ReleaseGateError("mixed release candidate attempts; re-run all candidate jobs")
        name = f"{base}-{revision}-{run_id}-{attempt}"
        matches = [artifact for artifact in artifacts if artifact.get("name") == name]
        if len(matches) != 1:
            raise ReleaseGateError(f"expected exactly one immutable artifact: {name}")
        artifact = matches[0]
        origin = artifact.get("workflow_run") or {}
        digest = artifact.get("digest")
        if (
            origin.get("id") != run_id
            or origin.get("head_sha") != run_head
            or artifact.get("expired") is not False
            or not isinstance(digest, str)
            or DIGEST_PATTERN.fullmatch(digest) is None
        ):
            raise ReleaseGateError(f"artifact identity or digest differs: {name}")
        results.append({
            "id": validated_run_id(str(artifact.get("id"))),
            "name": name,
            "producer_attempt": attempt,
            "sha256": digest.removeprefix("sha256:"),
        })
    if len({artifact["id"] for artifact in results}) != len(results):
        raise ReleaseGateError("artifact producer mapping repeats an identity")
    return results


def read_inventory(endpoint: str, collection: str) -> list:
    items = []
    delimiter = "&" if "?" in endpoint else "?"
    for page in range(1, 6):
        response = gh_json(f"{endpoint}{delimiter}per_page=100&page={page}")
        batch = response[collection]
        items.extend(batch)
        if len(items) == response["total_count"]:
            return items
        if len(batch) != 100:
            break
    raise ReleaseGateError(f"{collection} inventory changed or exceeds the audit bound")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact", action="append", default=[], metavar="JOB|NAME_PREFIX")
    parser.add_argument("--release-candidates", action="store_true")
    parser.add_argument("--same-attempt", action="store_true")
    options = parser.parse_args()
    try:
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        revision = os.environ.get("GITHUB_SHA", "")
        expected_head = os.environ.get("ARTIFACT_RUN_HEAD", revision)
        if REPOSITORY_PATTERN.fullmatch(repo) is None or any(
            SOURCE_REVISION_PATTERN.fullmatch(sha) is None for sha in (expected_head, revision)
        ):
            raise ReleaseGateError("invalid workflow repository or revision")
        run_id = validated_run_id(os.environ.get("GITHUB_RUN_ID", ""))
        same_attempt = (
            validated_run_id(os.environ.get("GITHUB_RUN_ATTEMPT", "")) if options.same_attempt else None
        )
        endpoint = f"/repos/{repo}/actions/runs/{run_id}"
        run_head = gh_json(endpoint).get("head_sha")
        # A pull request checkout can use the merge commit instead of the PR head.
        if run_head not in {expected_head, revision}:
            raise ReleaseGateError("artifact workflow run does not belong to this revision")
        specs = options.artifact
        if options.release_candidates:
            specs += [
                f"release package / {target}|rootlight-release-candidate-{target}"
                for target in RELEASE_TARGETS
            ]
        if not specs:
            raise ReleaseGateError("no artifact producer was specified")
        selected = select_artifacts(
            read_inventory(f"{endpoint}/jobs?filter=all", "jobs"),
            read_inventory(f"{endpoint}/artifacts", "artifacts"),
            run_id, run_head, revision,
            specs, same_attempt,
        )
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            ids = ",".join(str(artifact["id"]) for artifact in selected)
            print(f"artifact-ids={ids}", file=output)
            print(f"artifact-identities={json.dumps(selected, separators=(',', ':'))}", file=output)
        print(json.dumps(selected, indent=2))
    except (OSError, KeyError, ReleaseGateError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
