# Local static LLVM binding

All 52 upstream Git blobs remain byte-identical under upstream/files. The parser and native headers are unchanged. Local Cargo.toml, bindings/rust/build.rs and bindings/rust/lib.rs select exact already-vendored dependencies, track all native headers and expose the retained parser without npm or generation. Local ignore/attribute files retain all published inputs and exact byte hashes. Upstream MIT and npm ISC declarations are both retained unchanged; selecting the Rust/C build is not a legal or relicensing inference.
