# Package verification

Rootlight distributions are deterministic ZIP archives intended for per-user,
least-privilege installation. The archive does not enable daemon autostart.
Registration of the packaged platform template requires an explicit user
choice. The root npm package has a separate product contract: its lifecycle
scripts register and start the complete per-user Web UI service from this
verified native payload, and unregister it before npm removes package files.

Run the package contract and ownership checks:

```text
cargo run --locked --package xtask -- package-check
```

Build a package from release binaries:

```text
cargo run --locked --package xtask -- package-build \
  --target x86_64-unknown-linux-gnu \
  --version 0.1.0 \
  --source-revision 0123456789abcdef0123456789abcdef01234567 \
  --bin-dir target/release \
  --web-assets-dir apps/rootlight-web/frontend/dist \
  --web-notices artifacts/web/rootlight-web-third-party-notices.txt \
  --output-dir artifacts/packages
```

The command writes one immutable archive and a matching `.sha256` file. The
archive contains `package-manifest.json`, the license, all required binaries,
the stable launcher, an inert autostart template, and the exact bounded
`share/rootlight/web` asset inventory. The web asset directory must already
come from the pinned deterministic front-end build; Node.js is not copied into
or required by the native package. Verify the detached digests before opening
the archive, then independently compare every entry against the embedded
manifest.

### Configured TypeScript compiler on Windows x64

Stage the reviewed compiler input into a fresh directory with
`python -S -B scripts/stage_typescript_compiler.py stage --source source-inputs/toolchains/typescript-4.9.5 --payload <directory>`.
Give `package-build` the `--typescript-compiler-dir <directory>` option for
`x86_64-pc-windows-msvc`. The native assembler verifies the complete
source-derived inventory and stores it beneath `share/rootlight/typescript/4.9.5`.
The installer verifies every declared byte and records those paths beneath
`versions/<version>` in its ownership manifest. An updater must understand the
`typescript_compiler` inventory role before it accepts these ZIPs. Packages
assembled without the option retain the existing inventory.

The daemon selects the installed compiler only when its account-private
`%LOCALAPPDATA%/tomasmarekk/rootlight/data/typescript-programs.json` (or the
corresponding file under the explicit state override) authorizes the exact
canonical repository root and pins a `rootlight.typescript_program_toolchain/1` tool manifest
with `compiler_from_package` set to `true`. The manifest supplies the approved
external Node executable and Rootlight driver as its two tool members. The
daemon verifies the installed compiler and declaration files relative to its
own versioned executable. Its existing pinned request template still binds the
exact bundle fingerprint and library contents. The compiler ZIP carries the
publisher's license and third-party notices. Preferred-source rebuild evidence
and release attestation remain separate requirements.

Exercise the exact candidate lifecycle with an older archive built from the
same source revision:

```text
cargo run --locked --package xtask -- package-smoke \
  --baseline-archive artifacts/baseline/rootlight-0.0.0-x86_64-unknown-linux-gnu.zip \
  --archive artifacts/packages/rootlight-0.1.0-x86_64-unknown-linux-gnu.zip \
  --source-revision 0123456789abcdef0123456789abcdef01234567 \
  --output artifacts/packages/x86_64-unknown-linux-gnu.lifecycle.json
```

The lifecycle command installs the baseline side by side, applies and launches
the exact candidate, checks health and clean recovery, observes rollback after
a rejected health check, uninstalls owned files, and verifies that user and
unowned data remain unchanged. The immutable JSON report binds those
observations to the candidate archive digest and source revision.

Installers must preserve user data, activate new versions side by side, retain
the last good version for rollback, and remove only paths and platform
resources recorded in `state/install-manifest.json`.

The npm install smoke additionally packs the root and host platform packages,
installs them into a clean global prefix without registry access, verifies the
stable Web UI URL and direct session creation, exercises stop and restart, and
proves that `rootlight uninstall` removes the npm root package only after the
service and login registration are gone.
