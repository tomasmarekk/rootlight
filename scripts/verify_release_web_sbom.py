"""Verify a release SBOM against the checked-out npm lock and the packaged web files."""

import base64
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

NPM_HASH_NAMES = {"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}


def _web_file(name: str) -> bool:
    return name.startswith("share/rootlight/web/") or name == "licenses/rootlight-web-third-party-notices.txt"


def _require_exact(label: str, expected: dict, observed: dict) -> None:
    if expected != observed:
        missing = sorted(expected.keys() - observed.keys())
        extra = sorted(observed.keys() - expected.keys())
        changed = sorted(key for key in expected.keys() & observed.keys() if expected[key] != observed[key])
        raise ValueError(f"{label} differs: missing={missing}, extra={extra}, changed={changed}")


def verify_web_inventory(document: dict, lock_bytes: bytes, archive: Path) -> None:
    packages = json.loads(lock_bytes)["packages"]
    expected_npm = {}
    for path, package in packages.items():
        if not path:
            continue
        hashes = []
        if integrity := package.get("integrity"):
            algorithm, encoded = integrity.split("-", 1)
            hashes = [{
                "alg": NPM_HASH_NAMES[algorithm],
                "content": base64.b64decode(encoded, validate=True).hex(),
            }]
        expected_npm[path] = (path.rsplit("node_modules/", 1)[-1], package["version"], hashes)

    lock_digests = []
    observed_npm = {}
    for component in document["components"]:
        properties = {item["name"]: item["value"] for item in component.get("properties", [])}
        if component["bom-ref"] == "urn:rootlight:npm-application:web-ui":
            lock_digests.append(properties.get("rootlight:npm:package-lock-sha256"))
        path = properties.get("rootlight:npm:lock-path")
        if path is None and not component.get("purl", "").startswith("pkg:npm/"):
            continue
        if not path or path in observed_npm:
            raise ValueError(f"npm component has a missing or duplicate lock path: {path!r}")
        observed_npm[path] = (component["name"], component["version"], component.get("hashes", []))
    if lock_digests != [hashlib.sha256(lock_bytes).hexdigest()]:
        raise ValueError("web application SBOM lock digest differs")
    _require_exact("npm lock inventory", expected_npm, observed_npm)

    observed_files = {}
    for component in document["metadata"]["component"]["components"]:
        name = component["name"]
        if _web_file(name):
            if name in observed_files or component["type"] != "file":
                raise ValueError(f"invalid or duplicate SBOM web file: {name}")
            observed_files[name] = component["hashes"]
    expected_files = {}
    with ZipFile(archive) as package:
        for item in package.infolist():
            if not item.is_dir() and _web_file(item.filename):
                if item.filename in expected_files:
                    raise ValueError(f"duplicate packaged web file: {item.filename}")
                with package.open(item) as source:
                    digest = hashlib.file_digest(source, "sha256").hexdigest()
                expected_files[item.filename] = [{"alg": "SHA-256", "content": digest}]
    _require_exact("packaged web file inventory", expected_files, observed_files)
