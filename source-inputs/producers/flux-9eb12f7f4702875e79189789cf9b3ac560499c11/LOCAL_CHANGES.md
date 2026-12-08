# Local parser bridge

The directory name identifies the revision used to derive the controlled parser.
The maintained tree is based on the separately pinned revision in `PROVENANCE.json`.
Both revisions contain identical bytes for every upstream parser input listed in
`SELECTED_SOURCE_MAP.json`.

The `parser/` selection preserves the official AST, grammar, scanner actions and
ordinary syntax diagnostics. The controlled Ragel input and checked generated
Rust add typed native work/cancellation authority without changing token tables.
The controlled parser propagates `Result` through scanner/parser/conversion
calls, charges native construction/depth, and supports locations-only storage.
The original parser remains available for native compatibility controls.

Regex validation and time spellings longer than 35 UTF-8 bytes return explicit
unsupported-validation stops; neither produces a partially successful File.
Resource/cancellation stops also discard the File. Standard library allocation
outside checked reservations is not claimed to be a global heap guarantee.

Compilation uses checked-in generated Rust. It runs no generator, source
download, external build script or network acquisition. Ragel 7.0.1 and Colm
0.14.2 are generation prerequisites, separately authenticated during preparation.
No generator installation or version invocation occurs during compilation.

The selected local package aligns its exact regex pin from 1.12.2 to the already
reviewed workspace 1.13.0 input. The base inventory and native capsule record the historical inputs. The actual standalone lock is refreshed
offline; the changed dependency frame requires a new native20 execution and
Rootlight integration tests. No source acquisition is introduced by this change.

The selected package also aligns ordered-float from 3.9.2 to the already reviewed
workspace 5.3.0 source. Its checked NotNan construction and serialization APIs
remain the parser boundary. Both workspace and standalone locks use the same
version; the base inventory records the original source hashes.
No duplicate-version policy exception or source acquisition is introduced.

The internal Go tools select OpenTelemetry SDK and SDK metrics 1.47.0.
The Go module checksums include their metric experimentation module at 0.69.0.
`SOURCE_MANIFEST.json` pins the maintained files. The corresponding base files
are retained by SHA-256 under `originals/` and listed in `UPSTREAM_MANIFEST.json`.
