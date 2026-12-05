#!/usr/bin/env python3
"""Exercise archive-backed Cargo checkout restoration without compiling code."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from prepare_rust_source_bundle import ARCHIVES_PATH, LOCK_PATHS, VENDOR_PATH
from restore_cargo_published_locks import PUBLISHED_LOCKS, restore_published_locks


class PublishedCargoLocks(unittest.TestCase):
    def test_restores_only_authenticated_ignored_members(self):
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            subprocess.run(["git", "init", "--quiet"], cwd=checkout, check=True)
            inputs = list(LOCK_PATHS)
            locks = []
            for name, version in sorted(PUBLISHED_LOCKS):
                package = f"{name}-{version}"
                inputs.extend((
                    f"{ARCHIVES_PATH}/{package}.crate",
                    f"{VENDOR_PATH}/{package}/.gitignore",
                    f"{VENDOR_PATH}/{package}/.cargo-checksum.json",
                ))
                locks.append(checkout / VENDOR_PATH / package / "Cargo.lock")
            for relative in inputs:
                destination = checkout / relative
                destination.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(project / relative, destination)

            restore_published_locks(checkout)
            restored = [lock.read_bytes() for lock in locks]
            self.assertTrue(all(restored))
            restore_published_locks(checkout)
            self.assertEqual(restored, [lock.read_bytes() for lock in locks])

            locks[0].write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "existing published Cargo lock differs"):
                restore_published_locks(checkout)
            self.assertEqual(locks[0].read_bytes(), b"modified")


if __name__ == "__main__":
    unittest.main()
