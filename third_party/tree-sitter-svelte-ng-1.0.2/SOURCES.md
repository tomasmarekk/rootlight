# Svelte native sources

The preferred package uses tree-sitter-svelte-ng 1.0.2, published from
tree-sitter-grammars/tree-sitter-svelte commit
774a65aea563accc35f5d45fafa4d96ec5761f57. The crates.io SHA-256 is
ef0a71f9cf5e94373cc86c64893630c8a29bb25d3390a248268d08af2165fa37.
All twenty published files and their original modes are retained under
upstream/publication/original/ with the unchanged publication and inventory.
Preferred overrides are explicit in PATCHES.md and upstream/local-overrides.patch.

The publication omitted its declared MIT license file. LICENSE is copied from
the exact publisher VCS revision; its complete authenticated sixty-file source
archive, Git-tree and Git-blob inventory remain under upstream/vcs/. The HTML
0.23.0 generation-base publication, integrity inventory and MIT notice remain
under upstream/generation-html/. Its three support headers match this grammar
byte-for-byte. Preserve both upstream notices and authorship. Local changes do
not imply original authorship, exclusive ownership or eliminated supply-chain risk.

Compilation selects retained generated parser ABI 14, the corrected paired
scanner and complete C/header inputs. Existing versioned tree-sitter-language
0.1.7 and cc 1.2.67, including their transitive Rust inputs, are required;
standalone regression tests select the existing tree-sitter 0.26.11. Compilers,
SDKs and standard C headers are declared environment prerequisites. No build
downloads, grammar generation or npm lifecycle scripts are selected. The HTML
archive includes inert upstream prebuilds which are never linked or executed.
No complete JavaScript generator dependency graph or regeneration is claimed.

The retained upstream raw_text injection queries are inert metadata. Rootlight's
separately reviewed routes must classify each exact script/style body; a clean
host CST does not establish JavaScript/TypeScript/CSS, template operand binding,
reactive symbols, runes, component imports or framework execution. Source
preparation does not establish product support, corpus qualification or an
empty-cache build with independently blocked network access. Cargo resolution
and native/compiler verification remain separate unexecuted gates.
