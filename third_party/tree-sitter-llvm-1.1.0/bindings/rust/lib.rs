//! Static entry point for the retained LLVM IR Tree-sitter parser.
//! Parser tables and node metadata are authenticated local inputs.

use tree_sitter_language::LanguageFn;

unsafe extern "C" {
    fn tree_sitter_llvm() -> *const ();
}

/// Exact statically linked LLVM IR grammar entry point.
// SAFETY: the generated parser exports this immutable, process-lifetime language.
pub const LANGUAGE: LanguageFn = unsafe { LanguageFn::from_raw(tree_sitter_llvm) };

/// Native node schema from the same retained parser source frame.
pub const NODE_TYPES: &str = include_str!("../../src/node-types.json");
