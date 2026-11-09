//! Retained Slang grammar. A clean native tree does not certify shader execution.

use tree_sitter_language::LanguageFn;

unsafe extern "C" {
    fn tree_sitter_slang() -> *const ();
}

/// Return the pinned Slang parser entry point.
pub const LANGUAGE_SLANG: LanguageFn = unsafe { LanguageFn::from_raw(tree_sitter_slang) };

/// Inspect the exact generated node schema used by this parser.
pub const NODE_TYPES: &str = include_str!("../../src/node-types.json");

#[cfg(test)]
mod scanner_state_tests;

mod scope;
pub use scope::{CancellationProbe, ScannerRefusal, ScannerScope};

/// Scanner ownership and checked raw-string state policy for retained native trees.
pub const SCANNER_CONTRACT_IDENTITY: &str = "slang-scanner-owned-raw-state/1";
