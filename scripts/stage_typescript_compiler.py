#!/usr/bin/env python3
"""Verify and stage the reviewed TypeScript compiler distribution from local inputs."""

from __future__ import annotations

import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile

import verify_npm_source_bundle as npm


VERSION = "4.9.5"
ARCHIVE_NAME = f"typescript-{VERSION}.tgz"
ARCHIVE_URL = f"{npm.REGISTRY_URL}typescript/-/{ARCHIVE_NAME}"
ARCHIVE_BYTES = 11_620_433
ARCHIVE_SHA256 = "6e2faae079c9047aa921e8a307f0cec0da4dc4853e20bb31d18acc678f5bf505"
ARCHIVE_SRI = "sha512-1FXk9E2Hm+QzZQ7z+McJiHL4NW1F2EzMu9Nq9i3zAaGqibafqYwCVU6WyWAuyQRRzOlxou8xZSyXLEN8oKj24g=="
REGISTRY_SHA1 = "095979f9bcc0d09da324d58d03ce8f8374cbe65a"
REGISTRY_NAME = "registry-metadata.json"
REGISTRY_SHA256 = "667912062b6a4fc2a91decb593765d6da3112e942bc19cf4e92861d86638da78"
TAG_NAME = "upstream-tag.json"
TAG_SHA256 = "144773d71fa477a5dc227ddee1fda29e53a3ed0012d0ba9e61f2c30227429b82"
TAG_COMMIT = "ccf3d3c5f9b4bc2883d700870ed2dac454050f1f"
LOCK_SHA256 = "4a38ff7e9bd0caea18dfacde2d9bbb5515832d1473d0469d8063502bef840b93"
LOCK_REVISION = "9e88707940088cb1f4cd7dd210c9168a50dc347c"
SOURCE_REPORT = "distribution-closure.json"
MANIFEST = "compiler-manifest.json"
INSTALL_PATH = f"share/rootlight/typescript/{VERSION}"
DECLARATION = re.compile(r"lib/lib(?:\.[a-z0-9]+)*\.d\.ts\Z")
NOTICES = {"LICENSE.txt", "ThirdPartyNoticeText.txt"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise npm.BundleVerificationError(message)


def read_pinned(path: Path, expected: str, limit: int) -> bytes:
    require(".." not in path.absolute().parts, "parent traversal in input path")
    initial = npm._check_path(path, directory=False, label="compiler input")
    require(0 < initial.st_size <= limit, "compiler input exceeds its size bound")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        require(stat.S_ISREG(opened.st_mode) and not npm._is_link(opened)
                and npm._file_stamp(initial) == npm._file_stamp(opened),
                "compiler input changed before read")
        data = stream.read(limit + 1)
        closed = os.fstat(stream.fileno())
    final = npm._check_path(path, directory=False, label="compiler input")
    require(npm._file_stamp(initial) == npm._file_stamp(closed) == npm._file_stamp(final)
            and npm._stable_change_times(initial, opened, closed, final, windows=os.name == "nt")
            and len(data) == initial.st_size
            and sha256(data).hexdigest() == expected, "compiler input fails its SHA-256 pin")
    return data


def canonical_json(data: dict) -> bytes:
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")


def derive(archive: bytes, registry: bytes, tag: bytes) -> dict:
    metadata = npm._parse_json(registry, "registry metadata")
    dist = metadata["dist"]
    require((metadata["name"], metadata["version"], metadata["license"],
             dist["tarball"], dist["integrity"], dist["shasum"]) ==
            ("typescript", VERSION, "Apache-2.0", ARCHIVE_URL, ARCHIVE_SRI, REGISTRY_SHA1),
            "typescript registry metadata differs from reviewed identity")
    release_tag = npm._parse_json(tag, "upstream tag")
    require(release_tag["ref"] == f"refs/tags/v{VERSION}"
            and release_tag["object"]["type"] == "commit"
            and release_tag["object"]["sha"] == TAG_COMMIT,
            "typescript release tag differs from reviewed identity")
    proof = npm._verify_archive(archive, {
        "name": "typescript", "version": VERSION, "resolved": ARCHIVE_URL,
        "integrity": ARCHIVE_SRI,
    })
    members = proof["members"]
    require(proof["archive_root"] == "package" and proof["member_count"] == dist["fileCount"] == 108
            and all(member["kind"] == "file" for member in members)
            and sum(member["bytes"] for member in members) == dist["unpackedSize"] == 66_849_652
            and proof["license_metadata"] == {"license": "Apache-2.0"}
            and not proof["native_binary_files"], "typescript published inventory differs")
    return {
        "schema": "rootlight.typescript-compiler-distribution/1",
        "package": proof,
        "registry_metadata_sha256": REGISTRY_SHA256,
        "upstream_tag_metadata_sha256": TAG_SHA256,
        "upstream_tag_commit": TAG_COMMIT,
        "locked_authority": {
            "repository": "https://github.com/vuejs/vue",
            "revision": LOCK_REVISION,
            "path": "pnpm-lock.yaml",
            "sha256": LOCK_SHA256,
            "selector": f"/typescript@{VERSION}",
        },
        "preferred_source_rebuild_verified": False,
        "registry_signature_verified": False,
    }


def publish(destination: Path, files: dict[str, bytes]) -> None:
    destination = destination.absolute()
    require(".." not in destination.parts, "parent traversal in output path")
    npm._check_path(destination.parent, directory=True, label="staging parent")

    # Publish once all authenticated bytes are present in a fresh sibling tree.
    with tempfile.TemporaryDirectory(prefix=".typescript-distribution-", dir=destination.parent) as work:
        stage = Path(work) / "payload"
        stage.mkdir()
        stage.chmod(0o755)
        for relative, data in files.items():
            output = stage / relative
            for directory in reversed(output.relative_to(stage).parents):
                if directory != Path("."):
                    (stage / directory).mkdir(exist_ok=True)
                    (stage / directory).chmod(0o755)
            with output.open("xb") as stream:
                stream.write(data)
            output.chmod(0o644)
        npm._check_path(destination.parent, directory=True, label="staging parent")
        require(not os.path.lexists(destination), "compiler output already exists")
        stage.rename(destination)


def import_inputs(archive: Path, registry: Path, tag: Path, lock: Path, destination: Path) -> dict:
    """Publish the exact original and captured metadata as a fresh source input."""
    contents = read_pinned(lock, LOCK_SHA256, 250_000)
    stanza = f"\n  /typescript@{VERSION}:\n    resolution: {{integrity: {ARCHIVE_SRI}}}\n".encode()
    require(b"\n".join(contents.splitlines()).count(stanza) == 1,
            "reviewed vue lock lacks its unique typescript pin")
    archive_bytes = read_pinned(archive, ARCHIVE_SHA256, ARCHIVE_BYTES)
    registry_bytes = read_pinned(registry, REGISTRY_SHA256, 8_192)
    tag_bytes = read_pinned(tag, TAG_SHA256, 1_024)
    report = derive(archive_bytes, registry_bytes, tag_bytes)
    publish(destination, {ARCHIVE_NAME: archive_bytes, REGISTRY_NAME: registry_bytes,
                          TAG_NAME: tag_bytes, SOURCE_REPORT: canonical_json(report)})
    return report


def verify_inputs(source: Path) -> tuple[bytes, dict]:
    """Authenticate each locally retained input and independently rederive the report."""
    npm._check_path(source, directory=True, label="compiler source directory")
    require({entry.name for entry in source.iterdir()} ==
            {ARCHIVE_NAME, REGISTRY_NAME, TAG_NAME, SOURCE_REPORT}, "compiler source inventory differs")
    archive = read_pinned(source / ARCHIVE_NAME, ARCHIVE_SHA256, ARCHIVE_BYTES)
    registry = read_pinned(source / REGISTRY_NAME, REGISTRY_SHA256, 8_192)
    tag = read_pinned(source / TAG_NAME, TAG_SHA256, 1_024)
    report = derive(archive, registry, tag)
    expected = canonical_json(report)
    read_pinned(source / SOURCE_REPORT, sha256(expected).hexdigest(), len(expected))
    return archive, report


def payload_inputs(archive: bytes, report: dict) -> dict[str, bytes]:
    compiler = "lib/typescript.js"
    members = {row["path"].removeprefix("package/"): row for row in report["package"]["members"]}
    declarations = {name for name in members if DECLARATION.fullmatch(name)}
    require(len(declarations) == 73 and {compiler, *NOTICES} <= members.keys(),
            "compiler distribution lacks its reviewed runtime or notices")
    selected = declarations | NOTICES | {compiler}
    files = {}
    entries = []
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r|gz") as tar:
        for member in tar:
            name = member.name.removeprefix("package/")
            if name not in selected:
                continue
            row = members[name]
            with tar.extractfile(member) as stream:
                data = stream.read(row["bytes"] + 1)
            require(len(data) == row["bytes"] and sha256(data).hexdigest() == row["sha256"],
                    "staged compiler member differs from the verified distribution")
            if name in NOTICES:
                role, location = "notice", name
            else:
                role = "compiler" if name == compiler else "declaration"
                location = f"compiler/{name}"
            files[location] = data
            entries.append({"path": location, "role": role, "bytes": row["bytes"],
                            "sha256": row["sha256"], "archive_member": row["path"]})
    require(len(entries) == len(selected), "verified compiler member is missing from runtime payload")
    files[MANIFEST] = canonical_json({
        "schema": "rootlight.typescript-compiler-payload/1",
        "version": VERSION, "archive_sha256": ARCHIVE_SHA256, "license": "Apache-2.0",
        "install_path": INSTALL_PATH, "entries": sorted(entries, key=lambda row: row["path"]),
    })
    return files


def verify_payload(directory: Path, expected: dict[str, bytes]) -> None:
    """Check the complete staged runtime projection without executing it."""
    directories = {parent.as_posix() for path in expected for parent in Path(path).parents}
    actual = set()
    pending = [directory]
    while pending:
        parent = pending.pop()
        npm._check_path(parent, directory=True, label="compiler payload directory")
        for entry in parent.iterdir():
            name = entry.relative_to(directory).as_posix()
            if name in directories:
                pending.append(entry)
            else:
                require(name in expected, "unexpected compiler payload member")
                data = expected[name]
                read_pinned(entry, sha256(data).hexdigest(), len(data))
                actual.add(name)
    require(actual == expected.keys(), "compiler payload member is missing")


def main() -> int:
    """Run an explicitly selected local-only compiler distribution operation."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("import")
    for argument in ("archive", "registry-metadata", "upstream-tag", "vue-lock", "destination"):
        command.add_argument(f"--{argument}", required=True, type=Path)
    for action in ("verify", "stage"):
        command = commands.add_parser(action)
        command.add_argument("--source", required=True, type=Path)
        command.add_argument("--payload", required=action == "stage", type=Path)
    options = parser.parse_args()
    try:
        if options.command == "import":
            report = import_inputs(options.archive, options.registry_metadata, options.upstream_tag,
                                   options.vue_lock, options.destination)
        else:
            archive, report = verify_inputs(options.source)
            if options.payload is not None:
                files = payload_inputs(archive, report)
                if options.command == "stage":
                    publish(options.payload, files)
                verify_payload(options.payload, files)
    except (OSError, ValueError) as error:
        parser.exit(1, f"typescript compiler distribution: {error}\n")
    print(json.dumps({"operation": options.command, "archive_sha256": ARCHIVE_SHA256,
                      "published_members": report["package"]["member_count"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
