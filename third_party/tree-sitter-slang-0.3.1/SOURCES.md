# Retained Slang native inputs

The preferred generated parser and schema are the exact authenticated52-file
tree-sitter-grammars/tree-sitter-slang snapshot at
1dbcc4abc7b3cdd663eb03d93031167d6ed19f56, package0.3.1/ABI15.
All original files, Git blob identities, mode intent, the complete archive and
primary acquisition receipts remain under upstream/. MIT and conservative
inherited HLSL/C/C++ notices remain intact; these are third-party sources.

Local overrides pin language0.1.7,cc1.2.67 and test runtime0.26.11, track all
paired C headers, preserve exact bytes and replace unchecked scanner state.
Generated C and node schemas are unchanged. Static compilation uses retained
C11 parser/scanner plus reviewed versioned local Rust dependencies, never source
acquisition, npm/lifecycle scripts or grammar generation. Exact historical JS
generation dependency commits remain unproved; regeneration is not selected.

The preferred scanner rejects oversized/misaligned/null or non-ASCII delimiter
snapshots before copying and clears old state on refusal. Opening raw-string
delimiters admit sixteen ASCII basic characters; seventeen or non-ASCII ones
record an explicit unsupported-delimiter refusal rather than narrowing into
platform wchar_t. Native snapshots retain their process/platform wchar_t format;
cross-platform interchange is not certified.

One owned static cancellation probe and finite external-work budget remain alive
through set_language/scanner construction, parsing and result admission. A
thread-affine Rc callback lease survives safe reentrant guard destruction; borrowed
probes are rejected by the type contract. Reentrancy, callback panic, work,
malformed state and native allocation failure poison the native operation.
Standard Rust allocation of the small fixed Rc owner remains infallible, like
the upstream parser constructor; no recoverable Rust OOM or RSS fence is claimed.
Native null-allocation guards are tested through their null entry paths, not an
injected allocator failure.

The standalone initial native slice and all original scanner bytes remain
separate historical inputs. The product wrapper/scanner changes require fresh
actual compilation/native tests and exact source/artifact closure.
