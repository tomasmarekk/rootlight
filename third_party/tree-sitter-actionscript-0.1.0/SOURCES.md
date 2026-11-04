# ActionScript grammar provenance

The retained upstream is `https://github.com/jcs090218/tree-sitter-actionscript`
at commit `fa35936ae0f86260bc488373a0aa77556a948434`, Git tree
`1f73c489072adb95a454a6d697f74e701ab9f01a`. All 74 regular files,
2,920,358 bytes, are preserved in the exact codeload archive
`upstream/source.tar.gz`. The 149,007-byte archive has SHA-256
`c6c9468e82caee30ed417642e2ded3cc99afeeea63750b865b6c46430e3b343b`.
Every member was compared with its independently acquired Git blob. Complete
file inventories and executable intent match; all original files are non-executable.
`upstream/inventory.json` records the original Git paths, object IDs, modes,
physical byte counts and SHA-256 values.

Preferred `grammar.js`, generated `src/`, queries and native corpus fixtures
retain exact original bytes. The generated ABI15 parser has no external scanner
and exports `tree_sitter_actionscript`. Its SHA-256 is
`f4b778c44dfaa3e05fe4681afb527ffb23ae3531de7954183a598f121523b70e`.
No parser C table or grammar rule has been edited, generated or executed during
this preparation. The exact upstream generator version is unproved; upstream
metadata declares Tree-sitter CLI `^0.26.3`. A later regeneration requires a
separate reviewed step with a declared CLI, preferred-source hashes and retained
derived-output identities. Compilation does not invoke grammar generation.

The local unpublished Rust wrapper replaces upstream's obsolete Tree-sitter
`~0.20.3` binding with the already retained `tree-sitter-language = 0.1.7`
and `cc = 1.2.67`. It compiles only preferred `src/parser.c` with its paired
headers using the declared C11 compiler and standard headers. It neither runs
upstream scripts nor downloads code, invokes npm, or links the original
`parser.lib`/`parser.exp` archive members. Local version 0.1.0 follows upstream
metadata and does not claim a published or tag-identical Rust release.

The preferred `tree-sitter.json` corrects the grammar name and `.as` file type
to match the actual `actionscript` grammar and native factory. The exact upstream
configuration remains in the archive. `upstream/local-wrapper.patch` records
the local binding and configuration differences, including the original
configuration's missing final newline. Its application to the authenticated
originals is verified byte-for-byte against the preferred files.

The standalone `Cargo.lock` pins 24 registry dependencies resolved offline from
the versioned Cargo directory source, plus this local package. Dependency
resolution precedes compilation. All six native syntax tests subsequently pass
with Rust 1.97.1, MSVC and frozen offline release inputs. The `source-inputs.json`
execution flags describe source preparation; this later validation is recorded
separately. Neither the lockfile nor ordinary offline compilation
establishes empty-cache, independently network-blocked acceptance.

`LICENSE` retains the original MIT notice for Jen-Chieh Shen. Supplementary
Rileran, JavaScript and Tree-sitter notices preserve acknowledged upstream and
generator origins. They do not assert an exact historical commit ancestry for
every copied JavaScript or Rileran grammar fragment. The grammar includes
decompiler-oriented identifier characters and permissive class-body shapes;
native extraction requires language-owned source and ownership checks.

The complete licensed `IHook.as` witness comes from
`https://github.com/robotlegs/robotlegs-framework` at
`8473c64fafe5278c017780dd34011286b4a335dc`. Its 703 physical bytes include
21 CRLF line endings. Converting only CRLF to LF yields the exact 682-byte Git
blob; native tests retain the physical bytes for the authored coordinates.
The accompanying original MIT notice is retained beside the fixture.

| Retained fixture | Original path | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `tests/fixtures/actionscript/IHook.as` | `src/robotlegs/bender/framework/api/IHook.as` | 703 | `9a2c509d5c35a7be1704fd043bf0f133902955299f498f544a01e30e3ce41fb1` |
| `tests/fixtures/actionscript/LICENSE` | `LICENSE` | 1117 | `1af81b8514e11f725372aac0b2aff9e1a60c9d65fa9d900e889c5dac7f6d9fc4` |

Native syntax tests assert exact package/interface/method ownership, false
declarations in comments and strings, malformed or misplaced bodyless methods,
typed accessors and incremental rename/restoration coordinates. Those six native
controls have executed successfully. Product routing, structural lowering,
semantic bindings, installed-package qualification and whole-corpus coverage
remain separate unexecuted obligations. Ordinary offline compilation would not
establish empty-cache, independently network-blocked source-containment acceptance.
