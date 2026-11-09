//! Direct native snapshot bounds and cold/incremental component-name controls.

use std::ffi::{c_char, c_void};

unsafe extern "C" {
    fn tree_sitter_svelte_external_scanner_create() -> *mut c_void;
    fn tree_sitter_svelte_external_scanner_serialize(payload: *mut c_void, buffer: *mut c_char) -> u32;
    fn tree_sitter_svelte_external_scanner_deserialize(payload: *mut c_void, buffer: *const c_char, length: u32);
    fn tree_sitter_svelte_external_scanner_destroy(payload: *mut c_void);
}

#[test]
fn malformed_native_state_frames_restore_only_empty_context() {
    // The malformed lengths are backed by the complete declared input slice.
    // Guard bytes around the output prove serialization stays inside its frame.
    unsafe {
        let scanner = tree_sitter_svelte_external_scanner_create();
        assert!(!scanner.is_null());
        let mut frames = vec![vec![], vec![1], vec![1, 0], vec![2, 0, 0], vec![1, 1, 0], vec![1, 0, 0, 0], vec![1, 255, 255], vec![1, 1, 0, 255]];
        frames.push(vec![1; 1025]);
        for frame in frames {
            tree_sitter_svelte_external_scanner_deserialize(scanner, frame.as_ptr().cast(), frame.len().try_into().unwrap());
            let mut saved = [0xa5u8; 1026];
            let length = tree_sitter_svelte_external_scanner_serialize(scanner, saved.as_mut_ptr().add(1).cast());
            assert_eq!(length, 3);
            assert_eq!(&saved[1..4], &[1, 0, 0]);
            assert_eq!(saved[0], 0xa5);
            assert_eq!(saved[1025], 0xa5);
        }
        tree_sitter_svelte_external_scanner_destroy(scanner);
    }
}

#[test]
fn complete_long_unicode_snapshot_roundtrips_and_truncation_clears_prior_state() {
    let name = format!("Panel{}λ😀", "x".repeat(400));
    // CUSTOM126 is pinned by src/tag.h; the native format uses a full u16 length.
    let mut frame = vec![1, 1, 0, 126];
    frame.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
    frame.extend_from_slice(name.as_bytes());
    unsafe {
        let scanner = tree_sitter_svelte_external_scanner_create();
        assert!(!scanner.is_null());
        let mut saved = [0xa5u8; 1026];
        tree_sitter_svelte_external_scanner_deserialize(scanner, frame.as_ptr().cast(), frame.len().try_into().unwrap());
        let length = tree_sitter_svelte_external_scanner_serialize(scanner, saved.as_mut_ptr().add(1).cast());
        assert_eq!(length as usize, frame.len());
        assert_eq!(&saved[1..1+frame.len()], frame);
        for truncated in 0..frame.len() {
            tree_sitter_svelte_external_scanner_deserialize(scanner, frame.as_ptr().cast(), frame.len().try_into().unwrap());
            tree_sitter_svelte_external_scanner_deserialize(scanner, frame.as_ptr().cast(), truncated.try_into().unwrap());
            let length = tree_sitter_svelte_external_scanner_serialize(scanner, saved.as_mut_ptr().add(1).cast());
            assert_eq!(length, 3, "truncated={truncated}");
            assert_eq!(&saved[1..4], &[1, 0, 0]);
            assert_eq!(saved[0], 0xa5);
            assert_eq!(saved[1025], 0xa5);
        }
        tree_sitter_svelte_external_scanner_destroy(scanner);
    }
}

fn parser() -> tree_sitter::Parser {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&super::LANGUAGE.into()).unwrap();
    parser
}

fn refused(tree: &tree_sitter::Tree) -> bool {
    tree.root_node().has_error() || tree.root_node().to_sexp().contains("erroneous_end_tag")
}

#[test]
fn long_component_names_roundtrip_without_prefix_aliasing() {
    let prefix = format!("Panel{}", "x".repeat(300));
    for name in [prefix.clone(), "Panelλ".to_owned(), "Panel😀".to_owned()] {
        let before = format!("<{name}>before</{name}>");
        let after = format!("<{name}>after!</{name}>");
        let mut parser = parser();
        let mut old = parser.parse(&before, None).unwrap();
        assert!(!old.root_node().has_error(), "{name}");
        let start = name.len() + 2;
        old.edit(&tree_sitter::InputEdit {
            start_byte: start, old_end_byte: start + 6, new_end_byte: start + 6,
            start_position: tree_sitter::Point::new(0, start),
            old_end_position: tree_sitter::Point::new(0, start + 6),
            new_end_position: tree_sitter::Point::new(0, start + 6),
        });
        let incremental = parser.parse(&after, Some(&old)).unwrap();
        let cold = parser.parse(&after, None).unwrap();
        assert!(!cold.root_node().has_error());
        assert_eq!(incremental.root_node().to_sexp(), cold.root_node().to_sexp());
        let mismatched = format!("<{name}>text</{name}Different>");
        assert!(refused(&parser.parse(mismatched, None).unwrap()));
    }
    let unrepresentable = format!("Panel{}", "x".repeat(1100));
    let source = format!("<{unrepresentable}></{unrepresentable}>");
    assert!(refused(&parser().parse(source, None).unwrap()));
    let nested = format!("{}text{}", "<Panel>".repeat(200), "</Panel>".repeat(200));
    assert!(refused(&parser().parse(nested, None).unwrap()));
}
