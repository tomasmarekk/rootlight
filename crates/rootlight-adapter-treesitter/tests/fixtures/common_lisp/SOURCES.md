# Original Common Lisp call witnesses

The unchanged `eliza-pm.lisp`, `simple.lisp` and `LICENSE` come from
https://github.com/norvig/paip-lisp at
`9cea73837e439d331fe78d7b585e994c7113aac2`.
The complete sources preserve their physical bytes, including CRLF in
`simple.lisp`. Direct calls in `simple.lisp` join independently written local
functions with exact source ownership. The `eliza-pm.lisp` witness retains its
preceding load requirement, quoted forms, simple LOOP and both declarations;
its nested call remains unqualified because the enclosing `print` and `flatten`
applications lack a local function certificate. The tests do not evaluate the
loader, reader, package environment or runtime dispatch.

| Retained file | Original path | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `eliza-pm.lisp` | `lisp/eliza-pm.lisp` | 671 | `bd910ffc276d92341843d4c2ef230b6c1403b3eaf94fbe77dd14e9184b4fc752` |
| `simple.lisp` | `lisp/simple.lisp` | 3938 | `9c4627a19cde341cdedc06b51607cdc88e37dc6be2bc60818399d42fb420a41f` |
| `LICENSE` | `LICENSE` | 1090 | `2df4dbd87392e2f8a98e77d7d3cf39ed3c05342009e094d5200aab6b9256f159` |
