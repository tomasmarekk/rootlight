# Native module export grammar

The Rust build payload is imported from the MIT-licensed
`tree-sitter-typescript` 0.23.2 archive (SHA-256
`6c5f76ed8d947a75cc446d5fccd8b602ebf0cde64ccf2ffa434d873d7a575eff`).
Its source commit is `f975a621f4e7f532fe322e13c4f79495e0a7b2e7`.
The license omitted from the crate is restored from that exact commit.
Registry bookkeeping and compiled objects are excluded.

The JavaScript grammar dependency is the MIT-licensed npm release 0.23.1,
with verified integrity
`sha512-/bnhbrTD9frUYHQTiYnPcxyHORIw157ERBa6dqzaKxvR/x3PC4Yzd+D1pZIMS6zNg2v3a8BZ0oK7jHqsQo9fWA==`.
Its grammar, queries and license are retained under `javascript/`; grammar
imports and query metadata use that local path. No package install script or
network access is required to regenerate or build the native parser.

The TypeScript override admits `export type * from` and
`export type * as Name from`, including the existing string-valued namespace
name grammar. This follows the
[TypeScript 5.0 syntax](https://www.typescriptlang.org/docs/handbook/release-notes/typescript-5-0.html)
also discussed in [upstream issue 348](https://github.com/tree-sitter/tree-sitter-typescript/issues/348).

Both inherited and TypeScript reserved-identifier alternatives no longer prefer
`export` as an expression identifier at a statement boundary. Otherwise automatic semicolon
insertion consumes a valid multiline export as an identifier expression.
Property and public module-name positions still admit the keyword through
their existing identifier-name rules; native regressions cover these positions.
An optional, non-emitting external context marker exposes a pending module
`from` clause to the existing automatic-semicolon scanner. In that context only,
four-character keyword lookahead prevents insertion before `from`; longer
identifier spellings still allow insertion. Returning to ordinary lexing keeps
the keyword and intervening comments source-visible. The marker adds no scanner
payload, serialized state, allocation or resource limit.
Semicolon lookahead uses ECMAScript whitespace, including an interior U+FEFF,
rather than locale-dependent C whitespace classification.

Generated parser C, grammar JSON and node types are produced, not hand-edited,
with official Tree-sitter CLI **0.24.7**, ABI **14**. From this directory:

```sh
cd typescript && tree-sitter generate --abi 14
cd ../tsx && tree-sitter generate --abi 14
```

The unmodified source reproduces both published parsers, grammar JSON files
and node-type files byte-for-byte with this generator and JavaScript version.
The Rust bindings, build script and scanner entry points are unchanged.
Remove these source patches after a qualified upstream release passes the
multiline, type-only, identifier-name and incremental regressions.
The upstream contextual lexer remains permissive for invalid keyword identifiers
in some expression positions; this patch is not a complete syntax validator.
Error-free parsing is not proof of complete type or module semantics;
namespace-object resolution is independently qualified by the project adapter.


## Vue property names and automatic semicolons

The shared scanner retains its preceding letter predicate and also recognizes
ASCII digits, underscore and dollar after `in` and `instanceof`. At a complete
keyword frontier it uses the existing logical-or valid-symbol distinction
between expression continuations and type-member separators. This repairs
prefixed and bare keyword property names without a new scanner state, payload,
allocation or serialized field. It is not full Unicode IdentifierPart validation.
The property-signature name alone additionally admits the reserved `abstract`
token as a property identifier; global expression and reserved-name rules stay
unchanged. The six Vue native controls cover both unchanged originals, real
operators, type/member constructs, malformed sources and incremental/reset paths.
Native execution of those controls remains a required separate gate.

The exact current pre-repair37-file source frame, including all six generated
outputs, reproduced byte for byte with official Tree-sitter CLI0.24.7, ABI14,
and Node.js24.11.1. Applying the two source inputs regenerated only the TypeScript
and TSX parser C and grammar JSON files; node types and headers stayed identical.
The actual generator commands selected the authenticated Node executable through
`--js-runtime`. This establishes generated-byte lineage, not native syntax,
IR/semantic behavior or whole-repository qualification. The reviewed tool hashes
are CLI SHA256 6c62d6b77a730e0b550c5c6260db3d89a1f42309270867868fbf309c69210087
and Node SHA256 f13ac3ca23248dc389507e8fe38c34489ab7edb3e6d6700eb6da6a0b7e128eaf.
Compilation still uses only the complete local source graph; it never downloads
or regenerates a parser. Original archive, commit and license identities above
remain upstream provenance, separate from these local generated-file hashes.
