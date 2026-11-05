# Original TorQ Q witness

The unchanged physical `symcount.q` and full MIT `LICENSE` come from
`https://github.com/DataIntellectTech/TorQ` at commit
`a6cee6cef5f7e495c984d26193f3c3fb59ed60c0`. The source retains all seven CRLF pairs.
The checkout representation differs from the authored Git blob only by CRLF;
conversion was used only to verify a comparison digest. Native tests consume the
complete original physical bytes without newline conversion or prefix slicing.

| File | Original path | Physical bytes | Physical SHA-256 |
| --- | --- | ---: | --- |
| `symcount.q` | `code/dqe/symcount.q` | 329 | `43020deb9579d56a45500f1e37254219ebeba43a9fcd26d3b36abf6e59ac216d` |
| `LICENSE` | `LICENSE` | 1110 | `233d9884a8a825511b2d0ac3405113d3377aecffc574124041679f65b29e1131` |

The source-authored expectations are the named lambda at bytes 112..120,
explicit formals at 123..126 and 127..130, and the outer value variable at
207..210. The symbol text at 142..150 is inside a backtick literal. The preceding
`\d .dqe` remains a context command. Its later implicit lambda is a distinct
native owner; it does not change the earlier outer value's nearest lambda.

The primary language references are KX's function and context documentation:
`https://code.kx.com/q4m3/6_Functions/` and
`https://code.kx.com/q4m3/13_Commands_and_System_Variables/`.
The tests assert native fields and source spans, not Rootlight declarations,
Contains relations, resolved Reads, runtime dispatch or complete Q support.
Native parse behavior and all added assertions remain unexecuted at preparation.
