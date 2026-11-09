//! Compile the retained generated LLVM parser without regeneration or downloads.
//! Every native header is tracked so source identity changes force a rebuild.

fn main() {
    let mut build = cc::Build::new();
    build.include("src").file("src/parser.c");
    build.flag_if_supported("-std=c11");
    build.flag_if_supported("-Wno-unused-parameter");
    #[cfg(target_env = "msvc")]
    build.flag("-utf-8");
    for path in [
        "src/parser.c",
        "src/tree_sitter/parser.h",
        "src/tree_sitter/alloc.h",
        "src/tree_sitter/array.h",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    build.compile("tree-sitter-llvm");
}
