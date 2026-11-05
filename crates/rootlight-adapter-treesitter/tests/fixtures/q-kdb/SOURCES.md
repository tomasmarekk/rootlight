# Original Kdb Q fixture

`bucket.q` is the complete unchanged `taq/bucket.q` from
[KxSystems/kdb](https://github.com/KxSystems/kdb) at commit
`1daebf73349199b1318649fc2c5656cab2b4a7f2`. The adjacent `LICENSE` retains the full
upstream Apache License 2.0. No upstream NOTICE file was present in the reviewed
commit. `SOURCE.json` records physical SHA-256, byte counts and authenticated Git
blob identities. The fixture excludes the repository's binary distributions.

The source-authored contract selects `f` at bytes 407..408, its explicit `d` and
`s` parameters at 411..412 and 413..414, and the `d` value use at 429..430. The
earlier function `g` has separate same-named parameters. The later global `d`
assignment does not change the explicit formal owned by `f`.

These finite IR obligations do not establish runtime evaluation, calls, namespace
identity or whole-language completeness. The primary language references are
[KX function notation](https://code.kx.com/q/basics/function-notation/) and
[Q for Mortals functions](https://code.kx.com/q4m3/6_Functions/).
