#!/usr/bin/env python3
"""Restore the reviewed Cargo archive members excluded by upstream ignore rules."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile

from prepare_rust_source_bundle import (
    ARCHIVES_PATH, VENDOR_PATH, digest, linked_path, materialize_archive,
    registry_inputs, regular_source,
)


PUBLISHED_LOCKS = frozenset({("typed-path", "0.12.3"), ("zip", "9.0.5")})


def restore_published_locks(root: Path) -> None:
    """Restore only absent, ignored lockfiles after authenticating the archives."""
    packages = registry_inputs(root)
    with tempfile.TemporaryDirectory(prefix="cargo-published-locks-", dir=root) as temporary:
        additions: dict[Path, Path] = {}
        for name, version in sorted(PUBLISHED_LOCKS):
            checksum = packages[name, version]
            prefix = f"{name}-{version}"
            archive = regular_source(root, f"{ARCHIVES_PATH}/{prefix}.crate")
            manifest = regular_source(root, f"{VENDOR_PATH}/{prefix}/.cargo-checksum.json")
            lock = manifest.with_name("Cargo.lock")
            package = Path(temporary) / prefix
            materialize_archive(archive, package.parent, name, version, checksum)
            if json.loads(manifest.read_bytes()) != json.loads((package / manifest.name).read_bytes()):
                raise ValueError(f"Cargo checksum inventory differs from the archive: {prefix}")
            source = package / lock.name
            if os.path.lexists(lock):
                if linked_path(lock) or not lock.is_file() or digest(lock) != digest(source):
                    raise ValueError(f"existing published Cargo lock differs: {prefix}")
                continue
            relative = lock.relative_to(root).as_posix()
            ignored = subprocess.run(
                ["git", "check-ignore", "--quiet", "--", relative], cwd=root, check=False,
            )
            if ignored.returncode != 0:
                raise ValueError(f"missing published Cargo lock is not ignored: {prefix}")
            additions[lock] = source
        for destination, source in additions.items():
            with destination.open("xb") as stream:
                stream.write(source.read_bytes())
            print(f"Restored {destination.relative_to(root).as_posix()}")


if __name__ == "__main__":
    restore_published_locks(Path.cwd())
