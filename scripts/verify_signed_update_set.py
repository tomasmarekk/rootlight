#!/usr/bin/env python3
"""Verify protected release inputs with the native updater before publication."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from prepare_npm_packages import TARGETS, validate_release_version


def verify(artifacts: Path, version: str, cli: Path) -> None:
    validate_release_version(version)
    candidates = artifacts / "release-candidates"
    signed = artifacts / "update-release"
    (provenance,) = (artifacts / "release-trust").rglob("slsa-provenance.sigstore.json")
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        for target in TARGETS:
            name = f"rootlight-{version}-{target.triple}.zip"
            metadata = signed / target.triple / (name + ".update.json")
            # Use the catalog and protocol policy recorded by stable installations.
            context = {
                "updates_enabled": True,
                "current_version": "0.0.0",
                "last_good_version": "0.0.0",
                "channel": "stable",
                "platform": {"linux": "linux", "darwin": "macos", "win32": "windows"}[target.os_name],
                "architecture": target.triple.split("-", 1)[0],
                "now_unix_seconds": int(time.time()),
                "catalog_schema": 3,
                "protocol_major": 1,
                "protocol_minor": 7,
                "available_disk_bytes": shutil.disk_usage(work).free,
                "rollout_bucket": 0,
            }
            context_file = work / "context.json"
            context_file.write_text(json.dumps(context), encoding="utf-8")
            print(f"Verifying signed update for {target.triple}", flush=True)
            command = [
                cli, "update", "verify",
                "--metadata", metadata,
                "--metadata-signature", metadata.with_suffix(".sig"),
                "--artifact-signature", metadata.parent / (name + ".artifact.sig"),
                "--artifact", candidates / name,
                "--sbom", artifacts / "release-sbom" / target.triple / "rootlight-distribution.cdx.json",
                "--provenance", provenance,
                "--license-bundle", metadata.parent / "licenses.zip",
                "--public-key", signed / "rootlight-update-public-key.txt",
                "--context", context_file,
            ]
            result = json.loads(subprocess.check_output(command))["result"]
            if (
                result["type"] != "update_verified"
                or result["data"]["version"] != version
                or result["data"]["plan"]["artifact_file_name"] != name
            ):
                raise ValueError(f"verified update identity differs for {target.triple}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--client", type=Path, required=True)
    arguments = parser.parse_args()
    verify(arguments.artifacts, arguments.version, arguments.client)
