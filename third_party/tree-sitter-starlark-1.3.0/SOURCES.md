# Starlark grammar sources

The MIT-licensed upstream is tree-sitter-grammars/tree-sitter-starlark version
1.3.0 at commit a453dbf3ba433db0e5ec621a38a7e59d72e4dc69. All 67 authenticated
Git source files are retained in the unchanged upstream/source.tar.gz archive;
its complete inventory records original modes, Git blob identities and SHA-256.
Preferred extracted inputs preserve those bytes except the four local wrapper
overrides recorded with their originals and exact diff under upstream/.
The ignore override admits only the three authenticated provenance archives;
ordinary build outputs retain their upstream ignore rules.

The C parser, external scanner and all three paired support headers are unchanged.
The generated parser uses ABI 14. Rust dependencies are pinned to the existing
local tree-sitter-language 0.1.7 and cc 1.2.67 sources; the standalone test runtime
is the existing tree-sitter 0.26.11. The package remains outside the parent
workspace. Its C11 build reads retained files only, tracks every paired header
and performs no source download or parser generation.

The upstream grammar derives from tree-sitter-python 0.23.5 at commit
1ee3e775477f913ae3a46cde7a6a512deb06052c. Its authenticated complete source
archive, inventory, published package and MIT notice remain under
upstream/python-generation as inert generation provenance. The upstream
Node, Go, Swift, Python and CMake tooling is preserved without being executed.
No complete generator npm dependency graph is claimed or selected for builds.
Declared compilers, SDK and standard C headers are environment prerequisites.

The grammar admits some Python constructs beyond strict Starlark. A clean CST
alone cannot establish the language dialect, Bazel BUILD/WORKSPACE acceptance,
load target identity, macro expansion, evaluation or Calls. Rootlight's dedicated
Starlark query and lowering contracts must guard the written evidence they use.
The upstream dangling tags-query metadata is retained as original provenance;
Rootlight must select its own reviewed query inputs.

Preserve LICENSE and the Python generation MIT notice. Vendoring does not imply
original authorship, exclusive ownership or elimination of supply-chain risks.
This preparation establishes source identity only. Product registration, Cargo
resolution, compilation, native tests, corpus replays and empty-cache acceptance
with independent network denial remain unexecuted.
