# Versioned dependency inputs

These inputs are part of the project, not a dependency cache. External libraries
are permitted; compilation and packaging must not acquire source code.

## Rust inputs

`crates/` retains the original archives authenticated by the union of `Cargo.lock`,
`tests/native-grammars/Cargo.lock`, and `fuzz/Cargo.lock`, plus the producer's
authored Cargo lock when its complete reviewed tree is present, and the effective
native profile's `overlays/Cargo.lock`. `cargo/` contains
their complete published file inventories and generated Cargo checksum manifests.
Cargo resolves crates.io packages only through this local directory source.

`historical-cargo-checksums.json` preserves checksum metadata for three retired
packages whose exact digest exceptions are still needed when scanning Git
history. Its derived representation reconstructs the original checksum bytes,
binds their SHA-256 values and archive digests, and identifies the prior commit.
It contains no dependency implementation and is not a Cargo source. The secret
policy tests require these exact proofs for historical exceptions and reject
missing hashes or changed members. Unreferenced package trees and archives are
removed from the active source inventory when executable lockfiles change.

`cargo-source-closure.json` binds package identities, original archive checksums,
expanded file bytes, supplied license metadata, and executable intent. Verify it
against the current lockfiles and original archives before exporting sources.

Published upstream files, including ignore rules, package lockfiles, and agent
metadata, remain inert dependency data. They are not operating instructions or
rules for filtering this project's declared source inventory. Import the exact
authenticated inventory with its recorded file modes; do not alter upstream bytes
or add unrelated ignored local files. Retain license and provenance records.

`scripts/vendor_rust_sources.py --archives <reviewed-archive-directory>` is a
separate local preparation step. It accepts exactly the locked archive inventory,
performs no acquisition, and refuses an existing `source-inputs/` destination.
Repeated `--lock <project-relative-lock>` arguments select an explicit complete
union for a separate preparation. `--destination <fresh-directory>` stages only
Cargo inputs without replacing existing Rust, npm, or producer sources.
`scripts/prepare_rust_source_bundle.py` exports already versioned inputs without
consulting a dependency cache or fetching, resolving, or compiling code.

The explicit `--derive-cargo-members-from-archives` export option reconstructs
the complete Cargo directory inventory in a fresh temporary tree from versioned,
lock-authenticated `.crate` archives. It requires the versioned closure report to
match the unchanged strict verifier's result. This permits published members
omitted by upstream ignore rules to enter the fresh export without force-adding
them or changing upstream bytes. Locks, archives, the report, generated checksum
manifests, and every tracked source remain required versioned inputs. Missing
tracked files, changed present files, extra files, and linked checkout members
reject; the option never repairs the checkout. The export manifest records each
derived member's archive, checksum, physical member path, bytes hash, and mode;
restored verification authenticates that provenance again. The ordinary export
default still requires every expanded member to be tracked. `prepare-offline.sh`
selects the explicit archive-derived option before the strict restored-source
gate; no acquisition, dependency resolution, or build occurs during preparation.

Run `python -B scripts/restore_cargo_published_locks.py` before invoking Cargo in
a fresh Git checkout. CI runs the same command. It restores only the two reviewed
published lockfiles ignored by their own upstream rules, after verifying the
versioned archives against the locked digests and the Cargo checksum manifests.

## Advisory data

`advisory-databases/` retains a reviewed crates.io OSV data snapshot and its
official generation, source URL, archive digest, size, and record inventory in
`PROVENANCE.json`. These are advisory records, not implementation sources.
Upstream GCS generations expire, so `scripts/download-osv-database.sh` stages the
versioned archive into the scanner cache without network access and rejects
missing, truncated, linked, or changed source bytes. Updating this snapshot is a
separate reviewed preparation step; the script pins and provenance must agree.
The existing public advisory references remain inside the unchanged archive.

## Frontend distribution inputs

The canonical frontend lock resolves every non-root record to a versioned local
archive, including nested, development, optional, and other-platform packages.
`npm/upstream-package-lock.json` retains the exact original registry pins.
`npm/archives/` retains unchanged original distributions; declared replacements
live separately in `npm/local-distributions/`, with their own integrity and
redacted provenance. `npm/local-distributions.json` binds those replacements and
the original lock. No modified archive is presented as original upstream bytes.

`npm/npm-source-closure.json` records each locked placement, current archive
integrity, member inventory and modes, supplied licenses, provenance metadata,
and observed native binary files. Verification requires the canonical lock to
equal the upstream lock except for derived local paths and explicitly declared
replacement integrity. Original registry verification remains a separate scope.

`scripts/prepare_npm_source_bundle.py` reads the retained upstream lock for
separately authorized acquisition or copying previously acquired archives.
It does not install or execute packages.
`scripts/import_npm_source_bundle.py` verifies and publishes only already acquired
local inputs into a new destination; it never uses the network or a package cache.
`scripts/verify_npm_source_bundle.py` independently checks original registry
inputs, including strong SRI and package manifest identities.
`scripts/verify_local_npm_sources.py` checks the current all-local project inputs
and their exact canonical-lock projection without acquisition or installation.
The browser release gate independently checks the same origin projection and
current archive integrity before producing release evidence. It does not treat
report metadata or retained binaries as preferred-source acceptance.
Archive members retain their authored top-level directory; npm strips this layer
on installation and does not require its name to be `package`.

Fixture replacements preserve the license, manifest, runtime code and every
other member. Their evidence distinguishes historical verification of the
removed original archive from rechecking the currently retained replacement;
redacted removed bytes cannot prove reconstruction of the upstream archive.

`scripts/install_frontend_from_archives.py` stages authenticated inputs from an
immutable export into a separate work tree and uses the all-local canonical lock.
It requires a fresh dependency cache and an independently enforced OS network
boundary supplied by its caller. An offline option alone is not that boundary.
Distribution verification and installation do not establish complete preferred
sources for native, WASI, or bundled implementations. Their reports deliberately
leave preferred-source, frontend, signature, and build/packaging acceptance
claims false. Retained binaries are not implementation-source completeness.

## Configured TypeScript compiler distribution

`toolchains/typescript-4.9.5/` retains the original TypeScript npm archive,
captured npm registry metadata and upstream tag metadata. The archive matches
the SHA-512 integrity in the pinned Vue `pnpm-lock.yaml`. The derived
`distribution-closure.json` records all published members, their modes and
hashes, and the archive's supplied license metadata and provenance.

`scripts/stage_typescript_compiler.py import` verifies the original inputs and
the exact Vue lock before preparing a new source directory. The `verify` and
`stage` commands use only that source directory. The payload for
`share/rootlight/typescript/4.9.5` contains the compiler JavaScript, all 73
standard declaration files, the original license and third-party notices, and
a relative manifest binding each file to its archive member.

Staging performs no dependency resolution, installation, build, or source
execution. The Node executable and Rootlight's driver are separate host tools.
The daemon still requires host authorization of the interpreter bundle and the
target repository. The metadata records the observed release tag and archive
integrity. Preferred-source rebuild, registry signature, and native package
acceptance remain unverified.

## Native producer inputs

`producers/lightningcss-1d680fa14e9a089c92dc0929f869d6757ae91c30/`
retains the source archive associated with the locked Lightning CSS distribution.
The working tree applies the Yarn lock edits in `dependency-maintenance.json`.
The verifier authenticates that file against the reviewed archive revision and
checks the base and result of the edits. The archive preserves the original
lock, both MPL-2.0 licenses, upstream patches and Cargo inputs.
Upstream ignore files are inert data, not rules for excluding producer sources.

`scripts/import_lightning_producer_sources.py` publishes only already reviewed
local inputs into a fresh declared namespace. It does not acquire, compile or
execute producer code. `scripts/verify_lightning_producer_sources.py` rederives
the exact report, source inventory and archive-derived executable file intent;
unrecognized fields, changed inputs, extra files and traversal errors fail closed.
Raw archive directory modes are provenance, not Git-restored directory permissions.

Retained publisher metadata matches the authenticated local npm distribution
pins. Its separate capture is a caller observation, not independently proved
transport, a signature check or source-to-binary reproduction. The Yarn lock is
hash-bound authored input, not proof of complete transitive preferred sources.
The retained Cargo registry union covers that producer lock; it does not verify
the producer's local packages, Yarn preferred sources, or source-to-binary
reproduction. The producer's complete preferred-source dependency closure and
other native implementation sources remain unqualified; this inventory does not
qualify frontend or full-product source completeness.

## Producer distribution inputs

The separate
`producer-dependencies/lightningcss-1d680fa14e9a089c92dc0929f869d6757ae91c30/yarn-originals/`
namespace stores the distributions selected by the maintained Yarn lock and
their expanded working trees. `yarn-source-closure.json` records each original
archive member and the effective digest of every working file. For maintained
package manifests, the htmlnano documentation lock and its Docusaurus config
and sidebars, `dependency-maintenance.json` binds both versions to the same path.
The maintained documentation lock resolves each npm placement to a tarball in
its adjacent `archives/` directory. The verifier derives the registry tarball
identity from the package name and version, preserves npm aliases, and checks
the lock's integrity digest against every local archive. Node and npm can build
the documentation with an empty dependency cache using
`npm ci --offline --ignore-scripts` followed by `npm run build`.
The explicit domhandler 5 pin keeps npm's offline resolver on the reviewed
version. The lock includes optional and other-platform archives.

`scripts/verify_lightning_yarn_sources.py` independently rederives the raw-lock
selectors, root dependency edges and reachability. Every registry archive must
match both the lock's SHA-512 integrity and the resolved URL's SHA-1 fragment
before bounded decompression. Expanded files, implicit and empty directories,
canonical report bytes, supplied licenses and archive-derived executable intent
must match. Local `link:.` entries bind to the authored producer, not fabricated
registry packages or proof of an installer placement.

`scripts/import_lightning_yarn_sources.py` publishes only complete previously
acquired local inputs into a fresh declared destination. It rechecks prepared and
staged bytes before publication, never installs or executes package sources,
uses no dependency cache and performs no acquisition. Stable unlinked ancestors
are required; publication does not promise hostile-concurrency isolation or
crash durability. Complete inventories include the two authenticated published
`.DS_Store` members explicitly exempted by the root ignore rules. Unrelated local
operating-system files remain excluded.

Git does not preserve empty directories. Strict verification and export require
the complete authenticated directory inventory; a checkout containing the exact
regular files alone is not evidence that this requirement is met. Reproducible
export transport retains those verified empty directories with canonical modes.
Directory transport and raw archive metadata do not prove fresh Git restoration.

### Explicit source metadata restoration after checkout

Git records regular file bytes and a single executable bit, not empty directories
or full POSIX permission modes. Authenticated upstream files require the project's
byte-preserving attributes; line-ending conversion would change their identities.
The restoration utility cannot repair modified or missing regular source files.
Archive-derived normalized `755`/`644` file intent remains authoritative even when
the preparation host or Git index does not expose those permissions faithfully.

`scripts/restore_lightning_source_inputs.py` is a separate explicit preparation
step for the fixed producer and producer-dependency namespaces. It treats reports
only as bounded untrusted staging hints, copies existing regular bytes into a
temporary clone, applies hinted metadata there, and requires the original strict
archive/lock/report verifiers to authenticate that clone before changing metadata
in the original tree. It restores only authenticated missing directories and,
with `--restore-file-modes`, existing POSIX regular files' normalized modes. It
never creates, replaces, writes or deletes original regular source files, and
preserves existing directory permissions. Strict verification runs again after
restoration and regular-file byte conservation is checked independently.

On POSIX, explicitly permit authenticated file-mode normalization before export:

```sh
python3 -B scripts/restore_lightning_source_inputs.py --project . --restore-file-modes
python3 -B scripts/verify_lightning_yarn_sources.py --project .
python3 -B scripts/prepare_rust_source_bundle.py --derive-cargo-members-from-archives --destination <fresh-export-directory>
```

On Windows, `python -B scripts/restore_lightning_source_inputs.py --project .`
restores authenticated missing directories, not POSIX permission or executable
semantics. Git commands handling this full inventory may require a command-scoped
long-path option; do not shorten or relocate authenticated source identities:

```sh
git -c core.longpaths=true clone <repository> <fresh-checkout-directory>
git -c core.longpaths=true add -- source-inputs/producer-dependencies
```

These Git examples do not authorize filtering authenticated members or force-adding
unrelated ignored files. Required byte-preserving attributes and narrow exemptions
for authenticated upstream ignore-file matches remain part of the source contract.

Only complete namespace-parent absence is optional; partial, foreign, linked or
extra inventories reject. Producer metadata is restored before Yarn because Yarn
verification requires the complete producer association. Stable unlinked ancestors
and nonhostile concurrency are required. Restoration is not crash-atomic: a later
failure may leave only already authenticated directory or mode changes, and a safe
rerun reauthenticates them. No acquisition, dependency cache, installer, package
execution or Git-index operation occurs in the utility.

Exporters and verifiers never invoke Lightning metadata restoration implicitly and remain strict
about missing directories and POSIX file modes. The CI checkout/export callers
invoke this preparation explicitly; restored tar exports already retain their
verified empty-directory inventory and archive-derived file intent. Restoration
evidence does not prove preferred-source completeness, native source-to-binary
reproduction, legal-notice completeness, empty dependency caches, OS-denied
networking, or full-product build and packaging acceptance.

### Controlled local installation and read-only placement observation

`scripts/install_lightning_from_archives.py` stages strictly authenticated
producer bytes and original Yarn archives from immutable source inputs into a
separate fresh work tree and a genuinely empty dependency cache. It requires the
reviewed native security profile described below, applies its declared manifest,
lock and Rust source overlays, and preserves the resulting frozen Yarn pins.
An exact archive-derived offline mirror supplies the authenticated distributions; mirror collisions, missing inputs, tool mismatch,
source drift, nonzero child results and output reuse reject. The work root and
every ancestor must contain no entry named `package.json` or `yarn.json`.
No source acquisition, lifecycle hooks, cleanup or native build is performed.

The caller supplies a reviewed direct Node binary with its expected SHA-256 and
the pinned Yarn CLI file, not a PATH or tool-manager shim. Declared Node and Yarn
versions are prerequisites; this utility does not acquire them. Yarn runs with
`--offline --ignore-scripts --frozen-lockfile` and a controlled environment.
Closed bounded child-log identities and final strict source reauthentication
qualify local installer completion, not installed-tree acceptance. An offline
flag and empty cache do not independently prove OS-enforced network denial;
that boundary remains a separate caller responsibility and an unqualified claim.

`scripts/verify_lightning_installed_placements.py` is a separate read-only
observer for a closed, stable installed producer root and authenticated source
inputs. It checks every effective producer member (original bytes plus the
explicit security overlays) and observed registry package member's exact bytes, nonoptional ordinary-root and lock-stanza bindings, and
only the graph-declared local producer-root roles. Dependency lookup stops at the
nearest existing candidate; an archive's distinct stanza-edge obligations are
retained. Published fixture node_modules payloads remain ordinary archive bytes,
not installed dependency placements. Imported first-party helper origins must
match the exact caller-declared helper directory. No package code, installer,
child, cache or tool executable is consulted.

The observer only enumerates bounded generated .bin and top-level
node_modules/.yarn-integrity entries with lengths and hashes; bin winners,
wrappers, peers, ABI and metadata semantics remain unqualified. Omitted registry
identities are listed without proving optional or platform selection policy.
Successful member-byte, required-lock-placement and declared-root-role checks do
not qualify the whole installed tree, preferred-source completeness, legal-notice
completeness, provenance signatures, lifecycle/native rebuild, independently
OS-denied networking, or full-product build and packaging acceptance. Those
broader claims remain false in installation and observation evidence.

### Effective native security profile

`producer-security/lightningcss-1d680fa14e9a089c92dc0929f869d6757ae91c30/`
contains the executable profile used by the controlled installer. Each native
overlay's `upstream_sha256` identifies its input in the maintained producer
tree. The original source archive retains the historical locks.
The profile supports native binding builds, Flow declarations, TypeScript checks,
and native binding tests. Website publishing, benchmarks, WASM packaging and AST
regeneration remain preserved upstream material outside this supported profile.
Their historical dependency locks must not be used as an executable build plan.

The native JavaScript roots are `@napi-rs/cli`, `flowgen`, `typescript`, `uvu` and
the authored runtime dependency `detect-libc`. The Flow declaration tool uses
ShellJS 0.10.0 for directory creation. This resolution removes the native
profile's dependency on glob 7 while preserving the original publisher lock.
All pinned archives are retained with SHA-512 integrity, URL-bound SHA-1 and
exact member hashes.
The effective Cargo lock replaces vulnerable transitive versions and uses a
reviewed local `parcel_sourcemap` derivative pinned to checked `rkyv` 0.8.18.
CLI overlays also migrate clap argument groups and normalize the Windows project
root, preserving the existing command behavior under clap 4. The derivative's
`DERIVATION.json` binds the original registry archive, exact original and
derived source inventories, license boundary, replayable patch, and the binary
format change. Legacy rkyv 0.7 buffers are rejected; no existing producer caller
uses that serialization API. The original registry crate remains unchanged.

`scripts/verify_lightning_security_sources.py --project .` authenticates this
profile, its declared overlays and original archives. Installation projects an
offline Cargo directory-source configuration into the staged source tree, using
this invocation's authenticated local Cargo inputs. Local absolute paths occur
only in generated work-tree data. Export and restored-bundle verification bind
both original and effective Cargo locks, every derivative file and every archive.

`scripts/audit_npm_dependencies.py --project .` audits all distinct pinned
frontend/native npm versions, including development and optional dependencies,
using npm's documented bulk advisory endpoint. It submits only registry package
names and exact versions; any advisory, malformed response or network error
fails the check. No package source is downloaded or executed. Counts can change
when reviewed locks change. Cargo audits separately check the three product/test
locks and the effective producer lock; historical metadata is reviewed through
`policy/dependency-alert-triage.json`.

The regular frontend `npm run build` preloads
`scripts/check_lightning_frontend_boundary.cjs`. It binds the selected native
artifact to its authenticated archive member and permits only the currently
reviewed CSS `transform` minification options. Bundling, visitors and source maps
require a new explicit review; the guard fails before calling those native paths.
`node --test scripts/test_lightning_frontend_boundary.cjs` checks this boundary
against the installed platform artifact. The retained binaries are unchanged;
the advisory review records interface reachability and the absence of a
source-to-binary or embedded-dependency attestation.

Original provenance verification, effective input authentication and offline
installation are distinct from full source-to-binary reproduction. The profile
does not claim complete preferred sources, independent network-denial acceptance
or full-product native rebuilding merely because its source checks pass.

## Acceptance boundaries

Rust archive and directory-source verification proves the published input
inventories, not complete preferred sources or rebuild evidence for every
precompiled component. Import libraries, generated binary fixtures, and packaged
compiler executables require separate classification and provenance review.
Retained binaries are not substitutes for any missing implementation sources.
Frontend source completeness and legal-notice completeness are also unproven.
Verification does not establish original authorship, exclusive ownership, or
the absence of upstream vulnerabilities.

Full-product acceptance requires complete reviewed sources for every build and
packaging input, a preinstalled declared toolchain, initially empty dependency
caches, independently blocked network access, and successful build and packaging
verification. Neither an offline flag nor a prefetched cache proves this contract.


## Retained Git grammar archives

`git/tree-sitter-liquid-e45dbac8c5fa95b1f0e00e7e0c04bc8855823391.tar.gz`
retains the separately acquired original Liquid source archive (SHA-256
`8e8176fdeb87291b5932d2ae509f2206fcac28703a0445bd11bbe2ac410595e1`).
The complete47-blob revision, original Git modes, original paths and reversible
retained paths are bound in the local grammar's `UPSTREAM-INVENTORY.json`.
Upstream ignore/filter metadata and the prebuilt Node module remain inert
provenance data; production builds compile declared reviewed C sources only.
The active corrected grammar, generated tables and bounded stateless scanner
are separate derivatives whose complete file inventory is in `adapters/grammars.lock`.

`third_party/tree-sitter-wesl-0.1.0/` retains the separately authenticated WESL
Git archive and all 59 original files, with byte hashes, original Git modes and
reversible inert metadata paths in `SOURCE-INVENTORY.json`. The local static
binding compiles the unchanged ABI15 parser and external scanner with retained
`tree-sitter-language` and `cc` inputs; upstream package lifecycle hooks and
development dependencies do not participate in this build.
The wrapper prefixes two external Unicode range-count symbols through compiler
defines so WESL and WGSL can link together without changing upstream C bytes.

The complete `COPYRIGHT`, MIT, Apache and W3C notices are retained. The explicit
W3C 2023 notices in `grammar.js` and `src/scanner.c` remain unchanged; the
upstream manifest's MIT shorthand does not replace these per-file statements.
The isolated native grammar workspace and distinct WESL adapter use these same
pinned inputs. Adapter declarations and local parameter reads require their own
source-bound behavioral evidence; a native load test alone does not qualify them.
Discovery/service routing, import resolution, corpus coverage and whole-language
support remain separate. The distribution notice bundle preserves all four
retained notices without replacing their individual scope statements.

`third_party/tree-sitter-ron-0.2.0/` retains all 42 original files from the
separately authenticated RON Git revision, including MIT and Apache notices.
`SOURCE-INVENTORY.json` records the original blob IDs, Git modes and reversible
inert metadata paths. The local static binding compiles the unchanged ABI14
parser and external scanner; upstream generation and lifecycle hooks stay inert.
Its standalone `Cargo.lock` uses only the existing retained Rust inputs for the
small native load and edit tests. Production routing, IR, schema interpretation
and corpus qualification require separate behavioral integration.

`third_party/tree-sitter-typespec-0.0.1/` retains all 42 original files from
`happenslol/tree-sitter-typespec` revision
`395bef1e1eb4dd18365401642beb534e8a244056`, including its MIT notice.
`SOURCE-INVENTORY.json` preserves the authenticated blob identities, modes and
inert metadata paths. The local static binding compiles the unchanged ABI15
parser using the existing retained Rust inputs; upstream generators and lifecycle
hooks never run during compilation. Its standalone lock and native tests cover
grammar loading, written declarations and error retention. Production routing,
normalized ownership, type resolution and corpus qualification remain separate.

## LLVM IR generated parser

`third_party/tree-sitter-llvm-1.1.0/` retains all52 exact Git blobs from `benwilliamgraham/tree-sitter-llvm` commit `2914786ae6774d4c4e25a230f4afe16aa68fe1c1` under `upstream/files/`, with the complete authenticated archive in `source-inputs/git/tree-sitter-llvm-2914786ae6774d4c4e25a230f4afe16aa68fe1c1.tar.gz` (SHA-256 `9bd3183caf132fad3c4fac71458a92cba3c3529d298a4dbdce40899af2e9ec2e`). The active generated parser and headers are unchanged. A local static Rust/C binding uses the existing exact `tree-sitter-language`0.1.7 and `cc`1.2.67 sources; generation, npm lifecycle hooks and downloads are absent from compilation. The upstream MIT LICENSE/Cargo metadata is selected for this Rust/C path, while conflicting ISC npm metadata stays unmodified and explicitly recorded. This source inventory does not decide legal entitlement or establish native/corpus qualification.

## Svelte generated parser and bounded scanner

`third_party/tree-sitter-svelte-ng-1.0.2/` retains all twenty exact published
crate files, the authenticated publication/VCS/HTML archives and inventories,
the restored publisher MIT notice and inherited HTML notice. Original modified
inputs remain inert under `upstream/publication/original/`. The active generated
parser is unchanged. The separately reviewed scanner derivative preserves full
bounded state and UTF-8 names; paired native regressions and complete preferred
file fingerprints are recorded in `adapters/grammars.lock` and `PATCHES.md`.
Compilation uses existing exact local Rust inputs and generated C only. No
generator, lifecycle source download or upstream injection query is executed.
Body routing, native behavior, corpus qualification and empty-cache independently
network-blocked acceptance require separate source-bound evidence.

## Slang native source and shader dialect boundaries

The local tree-sitter-slang0.3.1 package retains the authenticated complete52-file
Git source snapshot and archive at1dbcc4abc7b3cdd663eb03d93031167d6ed19f56,
unchanged generated ABI15 parser/schema and MIT notices. Preferred Rust/C
wrappers own static cancellation probes and finite external work, reject
malformed native state before copying, and refuse unsupported raw delimiters.
Original modified files remain inert under upstream/original/. Exact existing
language0.1.7,cc1.2.67 and test runtime0.26.11 inputs are reused.

The declared Slang profile keeps language identity separate from its exact
selected native Slang or GLSL-compatible backend. Only complete clean source
with separately certified omitted trivia may donate direct written function
definitions. GLSL compatibility additionally requires an owned version450
directive. Native recovery, incomplete frames, work refusal or foreign state
cannot donate authority; shader environment, imports, types, differentiation,
overloads, References and Calls retain explicit source-scoped limitations.

Static compilation uses local retained C inputs; grammar regeneration and
historical unpinned JS generator dependencies are not selected or qualified.
The new source-only package/profile requires actual Cargo resolution, native
and corpus validation. Offline caches do not establish empty-cache
independently blocked-network acceptance.
