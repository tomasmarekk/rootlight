# Preferred native changes

All twenty original publication files, their exact archive, inventory and
executable intent remain unchanged under upstream/publication/. The generated
parser, grammar, node schema, tag table and three Tree-sitter headers are unchanged.

The preferred scanner and its state/name headers use a complete bounded tag-stack
frame. Oversized names or stacks refuse admission before state publication;
deserialization validates the entire frame before allocating or publishing tags.
Truncated, oversized, unknown-type and trailing frames clear existing state.
Custom tag names retain bounded UTF-8 scalar encoding, and implicit custom closing
tags compare full names. Template nesting uses checked wider counters, and raw-text
delimiter matching avoids locale-dependent byte-cast aliases. Native state/name
regressions are included but have not been executed during source preparation.

The preferred Cargo manifest selects the existing exact tree-sitter-language
0.1.7, cc 1.2.67 and standalone test runtime tree-sitter 0.26.11. The original
upstream test runtime 0.23 is inert. The package owns a standalone workspace.
The Rust binding adds only the native test module; the build wrapper tracks all
eight C/header inputs and executes no generator, installer or source download.
The package attributes preserve source bytes; its ignore file excludes only local
build output/lock and explicitly admits the three authenticated source archives.
