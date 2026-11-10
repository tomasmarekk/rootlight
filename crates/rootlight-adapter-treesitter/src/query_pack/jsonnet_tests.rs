//! Native producer tests pin the bounded standard Jsonnet authority subset.
//! Every extension negative proves native cleanliness before requiring refusal.

use super::*;
use crate::{GrammarFamily, registry::language_for};

fn tree(source: &[u8]) -> tree_sitter::Tree {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&language_for(GrammarFamily::Jsonnet))
        .unwrap();
    parser.parse(source, None).unwrap()
}

fn certificate<'a>(native: &tree_sitter::Tree, source: &'a [u8]) -> Context<'a> {
    Context::new(
        native.root_node(),
        source,
        true,
        16_384,
        &Cancellation::new(),
    )
    .unwrap()
    .unwrap()
}

fn reference_at(context: &Context<'_>, native: &tree_sitter::Tree, start: usize) -> bool {
    let mut cursor = native.walk();
    loop {
        let node = cursor.node();
        if node.start_byte() == start && context.references.contains_key(&node.id()) {
            return true;
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return false;
            }
        }
    }
}

#[test]
fn ordered_written_locals_and_formals_have_exact_native_reference_certificates() {
    let source =
        b"local BASE = 1; local choose(value) = local selected = value; selected; choose(BASE)";
    let native = tree(source);
    assert!(!native.root_node().has_error());
    let context = certificate(&native, source);
    assert!(context.admitted);
    assert_eq!(context.declarations.len(), 4);
    assert_eq!(context.definitions.len(), 4);
    assert_eq!(context.references.len(), 4);
    assert_eq!(
        context
            .references
            .values()
            .filter(|kind| **kind == "jsonnet.module")
            .count(),
        2
    );
    assert_eq!(
        context
            .references
            .values()
            .filter(|kind| **kind == "jsonnet.local")
            .count(),
        2
    );
}

#[test]
fn explicit_object_methods_keep_written_parameters_without_object_binding_authority() {
    let source = b"{ method(value):: value, field: 1 }";
    let native = tree(source);
    assert!(!native.root_node().has_error());
    let context = certificate(&native, source);
    assert!(context.admitted);
    assert_eq!(
        context
            .declarations
            .values()
            .filter(|written| written.syntax == "jsonnet.function")
            .count(),
        1
    );
    assert_eq!(
        context
            .declarations
            .values()
            .filter(|written| written.syntax == "jsonnet.parameter")
            .count(),
        1
    );
    assert_eq!(
        context
            .declarations
            .values()
            .filter(|written| written.syntax == "jsonnet.field")
            .count(),
        1
    );
    assert_eq!(context.definitions.len(), 3);
    assert!(context.references.is_empty());
}

#[test]
fn jrsonnet_native_clean_extensions_cannot_donate_jsonnet_bindings() {
    for source in [
        b"local value = null; value ?? 1".as_slice(),
        b"local value = {}; value?.member",
        b"local [first, ...rest] = [1, 2]; first",
        b"local {first, second: renamed} = {}; renamed",
        b"local ? = 1; 2",
        b"local VALUE = 1; [k + v for [k]: v in { a: 2 }]",
    ] {
        let native = tree(source);
        assert!(
            !native.root_node().has_error(),
            "extension negative must prove native overacceptance: {}",
            String::from_utf8_lossy(source)
        );
        let context = certificate(&native, source);
        assert!(!context.admitted);
        assert!(
            context.declarations.is_empty()
                && context.definitions.is_empty()
                && context.references.is_empty()
                && context.contexts.is_empty()
        );
    }
}

#[test]
fn current_standard_numeric_underscores_optional_else_and_importbin_stay_admitted() {
    for source in [
        b"local count = 1_000_000; if true then count".as_slice(),
        b"local amount = 0.000_001; amount",
        b"local binary = importbin 'payload.bin'; binary",
        b"local text = @'question?? and optional?. are text'; text",
        b"local text = 'triple ||| in an ordinary string'; text",
        b"// ||| in a comment\nlocal text = 1; text",
    ] {
        let native = tree(source);
        assert!(!native.root_node().has_error());
        let context = certificate(&native, source);
        assert!(context.admitted, "{}", String::from_utf8_lossy(source));
        assert_eq!(context.definitions.len(), 1);
    }
}

#[test]
fn parameter_defaults_and_nested_closures_cannot_fall_back_to_global_names() {
    let pack = super::super::QueryPack::compile_native(
        GrammarFamily::Jsonnet,
        GrammarFamily::Jsonnet,
        include_str!("../../queries/jsonnet.scm"),
    )
    .unwrap();
    let assert_unresolved =
        |source: &[u8], native: &tree_sitter::Tree, start: usize, written: &[u8]| {
            let end = start + written.len();
            assert_eq!(&source[start..end], written);
            let candidates = pack
                .extract_identity(
                    GrammarFamily::Jsonnet,
                    native,
                    source,
                    16_384,
                    &Cancellation::new(),
                )
                .unwrap();
            let refusal: Vec<_> = candidates
                .iter()
                .filter(|candidate| candidate.start == start && candidate.end == end)
                .collect();
            assert_eq!(refusal.len(), 2);
            assert!(refusal.iter().all(|candidate| {
                candidate.role == StructuralRole::Signature
                    && candidate.syntax == "jsonnet.unresolved_name"
                    && candidate.required
                    && candidate.native_depth > 0
            }));
            assert!(refusal[0].same_fact(*refusal[1]));
        };
    let default = b"local VALUE = 1; local choose(VALUE=VALUE) = VALUE; choose()";
    let native = tree(default);
    assert!(!native.root_node().has_error());
    let context = certificate(&native, default);
    let start = default
        .windows(b"VALUE=VALUE".len())
        .position(|part| part == b"VALUE=VALUE")
        .unwrap()
        + b"VALUE=".len();
    assert!(!reference_at(&context, &native, start));
    assert_eq!(context.references.len(), 2);
    assert_unresolved(default, &native, start, b"VALUE");
    let nested = b"local VALUE = 1; local outer(VALUE) = local inner() = VALUE; inner(); outer(2)";
    let native = tree(nested);
    assert!(!native.root_node().has_error());
    let context = certificate(&native, nested);
    let start = nested
        .windows(b"inner() = VALUE".len())
        .position(|part| part == b"inner() = VALUE")
        .unwrap()
        + b"inner() = ".len();
    assert!(!reference_at(&context, &native, start));
    assert_eq!(context.references.len(), 2);
    assert_unresolved(nested, &native, start, b"VALUE");
    let forward = b"local first = second, second = 1; first";
    let native = tree(forward);
    assert!(!native.root_node().has_error());
    let context = certificate(&native, forward);
    let start = forward
        .windows(b"= second".len())
        .position(|part| part == b"= second")
        .unwrap()
        + 2;
    assert!(!reference_at(&context, &native, start));
    assert_unresolved(forward, &native, start, b"second");
}

#[test]
fn collisions_opaque_scopes_and_forward_lazy_uses_remain_unresolved() {
    for source in [
        b"local VALUE = 1; local VALUE = 2; VALUE".as_slice(),
        b"local VALUE = 1; { local VALUE = 2, member: VALUE }",
        b"local VALUE = 1; [VALUE for VALUE in [2]]",
        b"local first = second, second = 1; first",
    ] {
        let native = tree(source);
        assert!(!native.root_node().has_error());
        let context = certificate(&native, source);
        assert!(context.admitted);
        if source.starts_with(b"local first") {
            let start = source
                .windows(b"= second".len())
                .position(|part| part == b"= second")
                .unwrap()
                + 2;
            assert!(!reference_at(&context, &native, start));
        } else {
            assert!(context.references.is_empty());
        }
    }
}

#[test]
fn explicit_scanner_error_sentinels_and_malformed_blocks_refuse_authority() {
    let language = language_for(GrammarFamily::Jsonnet);
    let kinds: Vec<_> = (0..language.node_kind_count())
        .filter_map(|id| language.node_kind_for_id(u16::try_from(id).unwrap()))
        .filter(|kind| kind.starts_with("_sb_err_"))
        .collect();
    assert_eq!(kinds.len(), 4);
    assert!(kinds.iter().all(|kind| sentinel(kind)));
    for source in [
        b"local value = ||| missing newline |||; value".as_slice(),
        b"local value = |||\nnot indented\n|||; value",
        b"local value = |||\n  unterminated",
    ] {
        let native = tree(source);
        let context = certificate(&native, source);
        assert!(!context.admitted);
        assert!(context.declarations.is_empty() && context.references.is_empty());
    }
}

#[test]
fn minimum_proof_work_and_actual_native_included_ranges_cannot_supply_a_file_certificate() {
    let source = b"xxxlocal value = 1; value";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&language_for(GrammarFamily::Jsonnet))
        .unwrap();
    parser
        .set_included_ranges(&[tree_sitter::Range {
            start_byte: 3,
            end_byte: source.len(),
            start_point: tree_sitter::Point::new(0, 3),
            end_point: tree_sitter::Point::new(0, source.len()),
        }])
        .unwrap();
    let native = parser.parse(source, None).unwrap();
    assert!(!native.root_node().has_error());
    assert_eq!(native.root_node().start_byte(), 3);
    assert!(
        !Context::new(
            native.root_node(),
            source,
            true,
            16_384,
            &Cancellation::new()
        )
        .unwrap()
        .unwrap()
        .admitted
    );
    assert!(
        !Context::new(
            native.root_node(),
            source,
            false,
            16_384,
            &Cancellation::new()
        )
        .unwrap()
        .unwrap()
        .admitted
    );
    assert!(
        Context::new(native.root_node(), source, true, 0, &Cancellation::new())
            .unwrap()
            .is_none()
    );
    let source = b"\xef\xbb\xbflocal value = 1; value";
    let native = tree(source);
    assert!(!native.root_node().has_error());
    assert!(certificate(&native, source).admitted);
}

#[test]
fn direct_local_continuations_do_not_authorize_nested_initializer_owners() {
    let source = b"local BASE = 1; local first = 2, second = 3; local selected = BASE; selected";
    let native = tree(source);
    assert!(!native.root_node().has_error());
    let context = certificate(&native, source);
    assert!(context.admitted);
    assert_eq!(context.references.len(), 2);
    let nested = b"local BASE = 1; local selected = (local BASE = 2; BASE); selected";
    let native = tree(nested);
    assert!(!native.root_node().has_error());
    let context = certificate(&native, nested);
    let start = nested
        .windows(b"2; BASE".len())
        .position(|part| part == b"2; BASE")
        .unwrap()
        + 3;
    assert!(!reference_at(&context, &native, start));
    assert_eq!(context.references.len(), 1);
}

#[test]
fn long_standard_strings_charge_lexical_proof_and_observe_cancellation() {
    let mut raw = Vec::from(b"'".as_slice());
    raw.extend_from_slice(&[b'a'; 4096]);
    raw.push(b'\'');
    let mut small = Budget {
        left: 1,
        exhausted: false,
    };
    assert!(!string_literal(&raw, &mut small, &Cancellation::new()).unwrap());
    assert!(small.exhausted);
    let mut enough = Budget {
        left: 32,
        exhausted: false,
    };
    assert!(string_literal(&raw, &mut enough, &Cancellation::new()).unwrap());
    let cancelled = Cancellation::with_deadline(std::time::Instant::now());
    let mut enough = Budget {
        left: 32,
        exhausted: false,
    };
    assert!(string_literal(&raw, &mut enough, &cancelled).is_err());
    for raw in [
        br"'valid\u0041 and \n escape'".as_slice(),
        b"'valid\nraw newline'",
        br"'valid\\backslash'",
    ] {
        let mut budget = Budget {
            left: 16,
            exhausted: false,
        };
        assert!(string_literal(raw, &mut budget, &Cancellation::new()).unwrap());
    }
}
