# HTML template fixture provenance

`reorder-list.html` is the unchanged `benchmarks/reorder-list/index.html` from
Vue at commit `9e88707940088cb1f4cd7dd210c9168a50dc347c`, licensed under MIT.
The adjacent `LICENSE` preserves its upstream notice.

Upstream: https://github.com/vuejs/vue
Source SHA256: `edaafe9dc7071e71be4b8456b8bd4d3d71100645d8b57149c682fb7d53caf758`

The fixture verifies source-authored generic markup only. Its external runtime
scripts are not loaded, and no Vue component, directive or browser behavior is
established by parsing these template bodies.

`authored-v-for.html` wraps seven byte-exact template bodies from the same Vue
revision in local, inert `text/x-template` elements. The wrappers supply distinct
IDs for testing. The interiors retain their original CRLF bytes and spaces.

| Original file | Template ID | Body byte range | SHA256 |
|---|---|---|---|
| `benchmarks/reorder-list/index.html` | `t` | `[384,915)` | `188bd6ae349c1bb5635700cadcd394160cde1834eedf9baa6834951a45bf977b` |
| `examples/classic/grid/index.html` | `grid-template` | `[399,1047)` | `75a88f7f14fcbe5456c641ea1d8ea47c2b616a6a2e6b52d017c890967e0fe46d` |
| `examples/classic/svg/index.html` | `polygraph-template` | `[416,713)` | `4bdbb00924f4b8a8d91887e068cacde50ea281879af430834cabbcf7e5a7f06b` |
| `examples/classic/tree/index.html` | `item-template` | `[674,1170)` | `abaa9f8de03d24b38d77a65604822cf84cf841e31f07e6fe070354a17490c7c8` |
| `examples/composition/grid.html` | `grid-template` | `[137,708)` | `7181a77c95ae82c2e7c2a7e85c40d3f7d670069cbc4cc6fb51419b24b951dbb8` |
| `examples/composition/svg.html` | `polygraph-template` | `[925,1178)` | `c1b371de9d5f262c29458f19a2b38e0db3225471140a727af26ec8be356d158e` |
| `examples/composition/tree.html` | `item-template` | `[123,557)` | `7abb5efa3bb767fd5401ab36f39206f4dc7fde2dadbfc6bf68675ad958bf4c82` |

The fixture verifies written attribute binder text with the HTML relations gap intact.

`mounted-commits.html` is the complete original
`examples/composition/commits.html` from the same revision and license.
Its original source SHA256 is `8270eeefbd2cf737ae0ff8fb1a92b5f575447a227d7cfd1d113ab0a4548c0edc`.
The fixture checks written binders on the native template wrapper and the
four-token object shorthand. The adjacent runtime script paths remain inert.
