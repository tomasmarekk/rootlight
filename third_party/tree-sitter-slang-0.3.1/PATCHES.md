# Preferred local changes

The generated parser/schema stay upstream-exact. Cargo uses existing exact Rust
inputs and a standalone workspace; the C11 build tracks parser/scanner and three
paired headers; byte attributes preserve authenticated inputs. The Rust binding
adds the owned static scanner scope and regression tests. The scanner checks
allocation/state bounds, exact ASCII delimiters and sixteen-character boundary,
and calls owned cancellation/work checkpoints before native progress. Originals
and the exact override diff are retained under upstream/.

Native parsing is source evidence only. Shader execution, imports, resource and
entry-point binding, differentiation, overloads and Calls remain unqualified.
