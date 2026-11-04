# Hack grammar provenance

The retained upstream is `https://github.com/slackhq/tree-sitter-hack` at commit
`1a7ded90288189746c54861ac144ede97df95081`, Git tree
`b743c20bdb61acfaec6373fab486b19240a901e1`. The complete published source tree,
403 regular files and 11,772,189 bytes, is preserved in the exact codeload archive
`upstream/source.tar.gz`. Its SHA-256 is
`d4e454333e2676cba7f6b1010ee1271398354dbb3f4d2c5decde5f099d16807e`.
Every file payload and executable bit was compared with its independently
fetched Git blob and mode. `upstream/inventory.json` retains every original path,
Git object ID, mode, byte count, archive mode and SHA-256.

Preferred `grammar.js`, `src/`, query and MIT license bytes remain unchanged.
The ABI13 generated parser exports `tree_sitter_hack` and requires the paired
`src/scanner.c` and `src/tree_sitter/parser.h`. Static ABI-range inspection puts
it within Tree-sitter 0.26.11's accepted interval 13 through 15; this observation
does not establish native loading, error-free parsing, compiler portability or
complete language coverage. No generator or upstream script was executed and
generated C was not hand-edited. The original scanner's allocation and state
deserialization assumptions are preserved; malformed-state safety is unqualified.

The local unpublished Rust wrapper replaces upstream's Tree-sitter 0.20.6
binding with the already versioned `tree-sitter-language = 0.1.7` and
`cc = 1.2.67`. `upstream/local-wrapper.patch` records the exact local manifest
and Rust binding changes. Compilation uses only retained C inputs and declared
standard compiler headers, without invoking upstream Cargo/npm lifecycle
scripts, downloading source or generating grammar tables. Upstream tooling and
instruction-like metadata in the archive are inert provenance. The complete
archive preserves published files even where upstream ignore rules omit them.

The original grammar has been archived. Reviewed public forks either preserve
the same native grammar while changing Node binding/distribution, or lag the
selected original. Local version 0.0.4 follows the upstream manifest and does not
claim a crates.io distribution or tag-identical release. The original MIT notice
is retained as `LICENSE`; `LICENSE.TREE-SITTER` preserves the acknowledged runtime
and parser-header project's MIT notice without asserting exact historical
ancestry for every generated fragment. Local vendoring does not imply original
authorship, exclusive ownership or elimination of supply-chain risk.

The standalone `Cargo.lock` candidate adapts the existing authenticated local
ActionScript binding lock without changing its registry dependency graph. Only
the local package name and version differ. Cargo resolution has not yet been
executed against this candidate. Both standalone and workspace locks require
frozen offline validation before native execution can be reported as successful.

The complete licensed physical `Node.hack` witness comes from
`https://github.com/hhvm/xhp-lib` at
`4ec138f7ac9ef6d2eb646075799860459d3fb0d4`, original path `src/core/Node.hack`.
Its 26,406 CRLF bytes have SHA-256
`cc88f12d676bd8a1ee0417759861db4fc5a4d2755c428fe087ed406a560e4e1a`.
Removing only CR from CRLF yields the exact original Git blob
`e21ebf20be3dc5d265f914773be0c79214befe70`. The accompanying complete MIT notice
is retained beside the fixture. Original class `node`, method `appendChild` and
parameter `$child` identifiers occupy physical half-open byte spans `[595,599)`,
`[3250,3261)` and `[3268,3274)` respectively. These independent source controls
are not derived from Rootlight IR.

The complete `DormField.php` content witness comes from
`https://github.com/hhvm/hack-codegen` at
`b8cb02260b9124fca1de2cfd47575ddfd6276e3c`, original path
`examples/dorm/core/DormField.php`. Its 1,265 exact LF bytes have SHA-256
`bd1329c9bfd7958cd57ec9aa84dbb114e5e475d123eaa9f730b8298e238ac81c`.
The authored `<?hh` marker identifies Hack despite its PHP suffix. Its complete
original MIT notice is retained under `tests/fixtures/hack-codegen/LICENSE`.

Native syntax, structural lowering, installed-package qualification, complete
corpus coverage and empty dependency caches with independently blocked network
access remain separate acceptance gates. At source preparation, no native test,
Cargo, compiler or Rootlight indexer execution has occurred. Later validation
must record its actual source frame and executed artifact identities separately.
