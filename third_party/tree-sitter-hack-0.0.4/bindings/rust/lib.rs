//! Static language handle for the authenticated Hack parser and paired scanner.
//! Native syntax structure does not establish type or dispatch bindings.

use tree_sitter_language::LanguageFn;

unsafe extern "C" {
    fn tree_sitter_hack() -> *const ();
}

/// Exposes the immutable ABI13 language table through its retained native factory.
// SAFETY: the paired generated C exports this factory with a static language
// table, and the local build script links that exact parser, scanner, and header.
pub const LANGUAGE: LanguageFn = unsafe { LanguageFn::from_raw(tree_sitter_hack) };

/// Retains the authenticated named-node inventory for structural query authors.
pub const NODE_TYPES: &str = include_str!("../../src/node-types.json");
