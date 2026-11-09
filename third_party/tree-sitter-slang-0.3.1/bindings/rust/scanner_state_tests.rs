//! Check native state bounds and current-source reparsing without accepting shader semantics.

use std::ffi::{c_char, c_void};

unsafe extern "C" {
    fn tree_sitter_slang_external_scanner_create() -> *mut c_void;
    fn tree_sitter_slang_external_scanner_destroy(payload: *mut c_void);
    fn tree_sitter_slang_external_scanner_serialize(payload: *mut c_void, buffer: *mut c_char) -> u32;
    fn tree_sitter_slang_external_scanner_deserialize(
        payload: *mut c_void,
        buffer: *const c_char,
        length: u32,
    );
    fn tree_sitter_slang_external_scanner_scan(
        payload: *mut c_void,
        lexer: *mut c_void,
        valid_symbols: *const bool,
    ) -> bool;
}

struct Scanner(*mut c_void);

impl Scanner {
    fn new() -> Self {
        // SAFETY: The C constructor returns either its owned zeroed allocation or null.
        let pointer = unsafe { tree_sitter_slang_external_scanner_create() };
        assert!(!pointer.is_null(), "test scanner allocation");
        Self(pointer)
    }

    fn restore(&mut self, bytes: &[u8]) {
        // SAFETY: This live allocation receives exactly the readable Rust slice length.
        unsafe {
            tree_sitter_slang_external_scanner_deserialize(
                self.0,
                bytes.as_ptr().cast(),
                u32::try_from(bytes.len()).unwrap(),
            );
        }
    }

    fn snapshot(&self) -> Vec<u8> {
        let mut guarded = [0xa5_u8; 1026];
        // SAFETY: The native API guarantees at most1024 output bytes; both canaries stay outside it.
        let length = unsafe {
            tree_sitter_slang_external_scanner_serialize(self.0, guarded[1..1025].as_mut_ptr().cast())
        } as usize;
        assert!(length <= 1024);
        assert_eq!((guarded[0], guarded[1025]), (0xa5, 0xa5));
        guarded[1..1 + length].to_vec()
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        // SAFETY: This guard destroys its unique scanner allocation exactly once.
        unsafe { tree_sitter_slang_external_scanner_destroy(self.0) };
    }
}

#[test]
fn malformed_or_oversized_restoration_clears_previous_delimiter() {
    let unit = if cfg!(windows) { 2 } else { 4 };
    let valid: Vec<u8> = (0..16).flat_map(|_| std::iter::once(b'A').chain(std::iter::repeat_n(0, unit - 1))).collect();
    let mut scanner = Scanner::new();
    scanner.restore(&valid);
    assert_eq!(scanner.snapshot(), valid);
    for invalid in [vec![1; unit + 1], vec![1; 16 * unit + 1], vec![1; 1024]] {
        scanner.restore(&valid);
        scanner.restore(&invalid);
        assert!(scanner.snapshot().is_empty());
    }
    for length in [1_u32, u32::MAX] {
        scanner.restore(&valid);
        // SAFETY: Refused lengths are checked before the deliberately null buffer can be read.
        unsafe {
            tree_sitter_slang_external_scanner_deserialize(scanner.0, std::ptr::null(), length);
        }
        assert!(scanner.snapshot().is_empty());
    }
    scanner.restore(&valid);
    scanner.restore(&[]);
    assert!(scanner.snapshot().is_empty());
}

#[test]
fn null_allocation_paths_refuse_without_dereferencing_payload_or_buffer() {
    let mut scanner = Scanner::new();
    scanner.restore(&[0, 0, 0, 0]);
    // SAFETY: Each public C entry checks null before touching its unavailable state or output.
    unsafe {
        assert_eq!(tree_sitter_slang_external_scanner_serialize(std::ptr::null_mut(), std::ptr::null_mut()), 0);
        assert_eq!(tree_sitter_slang_external_scanner_serialize(scanner.0, std::ptr::null_mut()), 0);
        tree_sitter_slang_external_scanner_deserialize(std::ptr::null_mut(), std::ptr::null(), u32::MAX);
        assert!(!tree_sitter_slang_external_scanner_scan(std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null()));
        tree_sitter_slang_external_scanner_destroy(std::ptr::null_mut());
    }
}

fn shape(tree: &tree_sitter::Tree) -> Vec<(String, std::ops::Range<usize>, bool)> {
    let mut result = Vec::new();
    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        result.push((node.kind().to_owned(), node.byte_range(), node.is_missing()));
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return result;
            }
        }
    }
}

#[test]
fn raw_string_incremental_reparse_matches_cold_source_shape() {
    struct Never;
    impl super::CancellationProbe for Never {
        fn is_cancelled(&self) -> bool { false }
    }
    let scope = super::ScannerScope::begin(Never, 2_000_000).unwrap();
    let before = "float choose(float x) { const char* text = R\"tag(value)tag\"; return x; }\n";
    let after = "float choose(float x) { const char* text = R\"next(value)next\"; return x; }\n";
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&super::LANGUAGE_SLANG.into()).unwrap();
    let mut old = parser.parse(before, None).unwrap();
    assert!(!old.root_node().has_error());
    old.edit(&tree_sitter::InputEdit {
        start_byte: 0,
        old_end_byte: before.len(),
        new_end_byte: after.len(),
        start_position: tree_sitter::Point::new(0, 0),
        old_end_position: tree_sitter::Point::new(1, 0),
        new_end_position: tree_sitter::Point::new(1, 0),
    });
    let incremental = parser.parse(after, Some(&old)).unwrap();
    let cold = parser.parse(after, None).unwrap();
    assert!(!cold.root_node().has_error());
    assert_eq!(shape(&incremental), shape(&cold));
    assert!(scope.work() > 0);
    scope.finish().unwrap();
}

#[test]
fn actual_raw_string_scan_accepts_sixteen_and_refuses_long_or_non_ascii_delimiters() {
    struct Never;
    impl super::CancellationProbe for Never {
        fn is_cancelled(&self) -> bool { false }
    }
    for (delimiter, accepted) in [("abcdefghijklmnop", true), ("abcdefghijklmnopq", false), ("\u{10041}", false)] {
        let scope = super::ScannerScope::begin(Never, 2_000_000).unwrap();
        let source = format!("float choose(float x) {{ const char* text = R\"{delimiter}(value){delimiter}\"; return x; }}\n");
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&super::LANGUAGE_SLANG.into()).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let result = scope.finish();
        if accepted {
            assert!(!tree.root_node().has_error(), "{}", tree.root_node().to_sexp());
            assert_eq!(result, Ok(()));
        } else {
            assert_eq!(result, Err(super::ScannerRefusal::UnsupportedDelimiter));
        }
    }
}
