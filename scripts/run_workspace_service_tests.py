#!/usr/bin/env python3
"""Run the service library and the remaining workspace tests in parallel."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def is_service_unit_test(package: str, executable: Path) -> bool:
    return (
        package == "rootlight-service"
        and re.fullmatch(r"rootlight_service-[0-9a-f]+", executable.stem) is not None
    )


def run_test(partition: str, record: Path, executable: Path, arguments: list[str]) -> int:
    is_service = is_service_unit_test(os.environ.get("CARGO_PKG_NAME", ""), executable)
    if is_service:
        listed = subprocess.check_output(
            [executable, "--list", "--format", "terse"], text=True
        )
        tests = sorted(line for line in listed.splitlines() if line.endswith(": test"))
        if not tests or len(set(tests)) != len(tests):
            raise ValueError("the service library test inventory is missing or ambiguous")
        inventory = {
            "partition": partition,
            "test_binary": executable.name,
            "tests": len(tests),
            "inventory_sha256": hashlib.sha256("\n".join(tests).encode()).hexdigest(),
        }
        serialized = json.dumps(inventory)
        with record.open("x", encoding="utf-8") as output:
            print(serialized, file=output)
        print(serialized, flush=True)
    if is_service == (partition == "service"):
        return subprocess.call([executable, *arguments])
    return 0


def run_partition(partition: str) -> None:
    version = subprocess.check_output(["rustc", "-vV"], text=True)
    [host] = [
        line.removeprefix("host: ")
        for line in version.splitlines()
        if line.startswith("host: ")
    ]
    workspace_tests = ["test", "--workspace", "--all-features", "--locked"]
    if os.environ.get("CARGO_NET_OFFLINE") == "true":
        workspace_tests.append("--offline")
    if partition == "workspace":
        # Cargo's default build includes examples that --tests omits.
        subprocess.run(["cargo", *workspace_tests, "--no-run"], check=True)
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as directory:
        record = Path(directory) / "service-tests.json"
        runner = [sys.executable, "-B", str(Path(__file__).resolve()), partition, str(record)]
        config = f"target.{host}.runner={json.dumps(runner)}"
        target = "--lib" if partition == "service" else "--tests"
        subprocess.run(
            ["cargo", "--config", config, *workspace_tests, target],
            check=True,
        )
        if not record.is_file():
            raise ValueError("Cargo did not offer the rootlight-service unit test binary")
    if partition == "workspace":
        # Keep rustdoc's native process isolation outside the custom Cargo runner.
        subprocess.run(["cargo", *workspace_tests, "--doc"], check=True)


if __name__ == "__main__":
    if len(sys.argv) < 2 or len(sys.argv) == 3 or sys.argv[1] not in {
        "service", "workspace"
    }:
        raise SystemExit("usage: run_workspace_service_tests.py {service|workspace}")
    partition, *options = sys.argv[1:]
    if options:
        record, executable, *arguments = options
        raise SystemExit(run_test(partition, Path(record), Path(executable), arguments))
    run_partition(partition)
