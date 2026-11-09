//! Compile the retained Svelte parser and corrected paired scanner.
//! Track every native header; no generation or source acquisition runs here.

fn main() {
    let mut build = cc::Build::new();
    build.std("c11").include("src").file("src/parser.c").file("src/scanner.c");
    #[cfg(target_env = "msvc")]
    build.flag("-utf-8");
    build.compile("tree-sitter-svelte");
    for path in [
        "src/parser.c",
        "src/scanner.c",
        "src/tag.h",
        "src/state.h",
        "src/name.h",
        "src/tree_sitter/parser.h",
        "src/tree_sitter/alloc.h",
        "src/tree_sitter/array.h",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
}
