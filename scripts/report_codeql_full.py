#!/usr/bin/env python3
"""Summarize the last confirmed processing of each complete-source analysis."""

from collections import defaultdict
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import unquote

from orchestrate_release import REPOSITORY_PATTERN, ReleaseGateError, gh_json, validated_run_id


def source_group(uri: str) -> str:
    parts = unquote(uri).removeprefix("%SRCROOT%/").split("/")
    if parts[0] in {"source-inputs", "third_party"}:
        return "Upstream sources"
    if any(part in {"fixtures", "testdata", "tests"} for part in parts):
        return "Test inputs"
    if parts[0] in {"apps", "crates", "fuzz", "packaging", "scripts", "xtask"}:
        return "Maintained sources"
    return "Other or unmapped sources"


def extraction_diagnostics(run: dict) -> tuple[dict, dict]:
    extracted = defaultdict(set)
    warned = defaultdict(set)
    artifacts = run.get("artifacts", [])
    for invocation in run.get("invocations", []):
        for notice in invocation.get("toolExecutionNotifications", []):
            descriptor = notice.get("descriptor", {}).get("id", "")
            if descriptor.endswith("/successfully-extracted-files"):
                bucket = extracted
            elif descriptor.endswith("/extraction-warnings") or (
                "/extractor/" in descriptor and notice.get("level") in {"error", "warning"}
            ):
                bucket = warned
            else:
                continue
            for location in notice.get("locations", []):
                artifact = location.get("physicalLocation", {}).get("artifactLocation", {})
                uri = artifact.get("uri")
                index = artifact.get("index")
                if not uri and isinstance(index, int) and 0 <= index < len(artifacts):
                    uri = artifacts[index].get("location", {}).get("uri")
                if isinstance(uri, str) and uri:
                    bucket[source_group(uri)].add(uri)
    return extracted, warned


def diagnose(directory: Path) -> None:
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        print("## Complete-source extraction diagnostics\n", file=summary)
        paths = sorted(directory.glob("*.sarif"))
        for path in paths:
            if path.stat().st_size > 512 * 1024 * 1024:
                print("SARIF exceeds the diagnostic report size limit. Raw evidence remains available.", file=summary)
                continue
            for run in json.loads(path.read_bytes()).get("runs", []):
                extracted, warned = extraction_diagnostics(run)
                if not extracted and not warned:
                    print("The analysis reported no file-level extraction diagnostics.", file=summary)
                    continue
                print("| Source group | Files reported as extracted | Files with extractor warnings or errors |", file=summary)
                print("| --- | ---: | ---: |", file=summary)
                for group in sorted(extracted.keys() | warned.keys()):
                    print(f"| {group} | {len(extracted[group])} | {len(warned[group])} |", file=summary)
                print("\nFile groups may overlap between the two measures. Query findings are counted separately.", file=summary)


def results_for_upload(document: dict) -> int:
    removed = 0
    for run in document["runs"]:
        for invocation in run.get("invocations", []):
            removed += len(invocation.pop("toolExecutionNotifications", []))
    return removed


def prepare_upload(source: Path, destination: Path) -> None:
    paths = sorted(source.glob("*.sarif"))
    if not paths:
        raise ValueError("no complete-source SARIF results for upload")
    destination.mkdir()
    for path in paths:
        document = json.loads(path.read_bytes())
        removed = results_for_upload(document)
        with (destination / path.name).open("x", encoding="utf-8") as output:
            json.dump(document, output, ensure_ascii=False, separators=(",", ":"))
        findings = sum(len(run.get("results", [])) for run in document["runs"])
        print(f"Prepared {findings} findings for upload. Raw SARIF retains {removed} tool notifications.")


def last_success(repository: str, language: str, run_id: int) -> str:
    base = f"/repos/{repository}/actions"
    recent = gh_json(f"{base}/workflows/codeql-full.yml/runs?branch=main&per_page=12")
    for run in recent.get("workflow_runs", []):
        previous_id = validated_run_id(str(run.get("id")))
        if previous_id == run_id:
            continue
        jobs = gh_json(f"{base}/runs/{previous_id}/jobs?filter=latest&per_page=100")
        for job in jobs.get("jobs", []):
            completed = job.get("completed_at") or ""
            if (
                job.get("name") == f"full source processing / {language}"
                and job.get("conclusion") == "success"
                and re.fullmatch(r"[0-9T:Z-]+", completed)
            ):
                return completed
    return "No successful processing in the last 12 complete-source runs"


def main(language: str, outcome: str) -> None:
    if language not in {"rust", "javascript-typescript"}:
        raise ValueError("unexpected CodeQL language")
    repo = os.environ["GITHUB_REPOSITORY"]
    if REPOSITORY_PATTERN.fullmatch(repo) is None:
        raise ValueError("invalid GitHub repository")
    if outcome == "success":
        status = "GitHub processed the results from this run"
    else:
        try:
            record = last_success(repo, language, validated_run_id(os.environ["GITHUB_RUN_ID"]))
        except ReleaseGateError:
            record = "History unavailable from GitHub Actions"
        status = f"Processing failed for this run. Last successful processing: {record}"
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        print(f"## Complete-source CodeQL for {language}\n\n{status}\n", file=summary)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--sarif"]:
        diagnose(Path(sys.argv[2]))
    elif sys.argv[1:2] == ["--prepare-upload"]:
        prepare_upload(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        main(*sys.argv[1:])
