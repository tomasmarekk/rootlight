//! Pin actual backend-specific query certificates and refusal boundaries.
//! Native-clean foreign/partial data never becomes a Slang module certificate.

use super::*;
use crate::registry::{GrammarFamily, language_for};

struct Never;
impl tree_sitter_slang::CancellationProbe for Never {
    fn is_cancelled(&self) -> bool {
        false
    }
}

fn tree(family: GrammarFamily, source: &[u8]) -> tree_sitter::Tree {
    let scope = (family == GrammarFamily::Slang)
        .then(|| tree_sitter_slang::ScannerScope::begin(Never, 2_000_000).unwrap());
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&language_for(family)).unwrap();
    let result = parser.parse(source, None).unwrap();
    if let Some(scope) = scope {
        scope.finish().unwrap();
    }
    result
}

#[test]
fn each_native_backend_compiles_its_own_query_and_retains_exact_slang_certificates() {
    for (family, source, module, context) in [
        (
            GrammarFamily::Slang,
            include_bytes!("../../tests/fixtures/slang/primitives.slang").as_slice(),
            "slang.native_slang.file",
            "slang.native_slang.function_context",
        ),
        (
            GrammarFamily::Glsl,
            include_bytes!("../../tests/fixtures/slang/blur_0x6F8D57E9.frag.slang").as_slice(),
            "slang.native_glsl.file",
            "slang.native_glsl.function_context",
        ),
    ] {
        let native = tree(family, source);
        assert!(!native.root_node().has_error());
        let pack = super::super::QueryPack::compile_native(
            GrammarFamily::Slang,
            family,
            include_str!("../../queries/slang.scm"),
        )
        .unwrap();
        let captures = pack
            .extract_identity(
                GrammarFamily::Slang,
                &native,
                source,
                16_384,
                &Cancellation::new(),
            )
            .unwrap();
        assert_eq!(
            captures
                .iter()
                .filter(|item| item.role == StructuralRole::Module && item.syntax == module)
                .count(),
            1
        );
        assert_eq!(
            captures
                .iter()
                .filter(|item| item.role == StructuralRole::Declaration
                    && item.syntax == "slang.function")
                .count(),
            1
        );
        assert_eq!(
            captures
                .iter()
                .filter(
                    |item| item.role == StructuralRole::Definition && item.syntax == "slang.name"
                )
                .count(),
            1
        );
        assert_eq!(
            captures
                .iter()
                .filter(|item| item.role == StructuralRole::Signature
                    && item.syntax == context
                    && item.required)
                .count(),
            1
        );
        assert!(
            captures
                .iter()
                .filter(|item| item.syntax.starts_with("slang."))
                .all(|item| item.role != StructuralRole::Call)
        );
    }
}

#[test]
fn glsl_clean_tree_without_an_owned_version450_marker_has_no_slang_authority() {
    let pack = super::super::QueryPack::compile_native(
        GrammarFamily::Slang,
        GrammarFamily::Glsl,
        include_str!("../../queries/slang.scm"),
    )
    .unwrap();
    for source in [
        b"float adjust(float value) { return value; }\n".as_slice(),
        b"// #version 450\nfloat adjust(float value) { return value; }\n".as_slice(),
        b"#if 0\n#version 450\n#endif\nfloat adjust(float value) { return value; }\n".as_slice(),
    ] {
        let native = tree(GrammarFamily::Glsl, source);
        assert!(!native.root_node().has_error());
        let context = Context::new(
            native.root_node(),
            source,
            true,
            16_384,
            &Cancellation::new(),
        )
        .unwrap()
        .unwrap();
        assert!(context.frame.is_none());
        assert!(
            context
                .candidate(
                    native.root_node(),
                    StructuralRole::Module,
                    source,
                    &Cancellation::new()
                )
                .unwrap()
                .is_none()
        );
        let candidates = pack
            .extract_identity(
                GrammarFamily::Slang,
                &native,
                source,
                16_384,
                &Cancellation::new(),
            )
            .unwrap();
        assert_eq!(candidates.len(), 2);
        let refusal: Vec<_> = candidates
            .iter()
            .filter(|candidate| {
                candidate.role == StructuralRole::Signature
                    && candidate.syntax == "slang.native_context_unavailable"
            })
            .collect();
        assert_eq!(refusal.len(), 1);
        let refusal = refusal[0];
        assert!(refusal.required);
        assert_eq!(refusal.start, 0);
        assert_eq!(refusal.end, source.len());
        assert_eq!(refusal.native_depth, 0);
        assert!(candidates.iter().all(|candidate| matches!(
            candidate.role,
            StructuralRole::Root | StructuralRole::Signature
        )));
    }
}

#[test]
fn source_allocation_foreign_grammar_and_incomplete_frame_cannot_lend_module_proof() {
    let source = include_bytes!("../../tests/fixtures/slang/primitives.slang");
    let native = tree(GrammarFamily::Slang, source);
    let context = Context::new(
        native.root_node(),
        source,
        true,
        16_384,
        &Cancellation::new(),
    )
    .unwrap()
    .unwrap();
    let another = source.to_vec();
    assert!(
        context
            .candidate(
                native.root_node(),
                StructuralRole::Module,
                &another,
                &Cancellation::new()
            )
            .unwrap()
            .is_none()
    );
    assert!(
        Context::new(
            native.root_node(),
            source,
            false,
            16_384,
            &Cancellation::new()
        )
        .unwrap()
        .unwrap()
        .frame
        .is_none()
    );
    let foreign = tree(GrammarFamily::Cpp, source);
    assert!(
        Context::new(
            foreign.root_node(),
            source,
            true,
            16_384,
            &Cancellation::new()
        )
        .unwrap()
        .unwrap()
        .frame
        .is_none()
    );
    let registry = super::super::QueryPackRegistry::uninitialized_for_test();
    assert!(
        registry
            .get_for_tree(
                GrammarFamily::Slang,
                GrammarFamily::Slang,
                &foreign,
                &Cancellation::new()
            )
            .is_err()
    );
}

#[test]
fn exhausted_context_census_refuses_the_actual_identity_query_operation() {
    let source = include_bytes!("../../tests/fixtures/slang/primitives.slang");
    let native = tree(GrammarFamily::Slang, source);
    let pack = super::super::QueryPack::compile(
        GrammarFamily::Slang,
        include_str!("../../queries/slang.scm"),
    )
    .unwrap();
    let error = pack
        .extract_identity(
            GrammarFamily::Slang,
            &native,
            source,
            1,
            &Cancellation::new(),
        )
        .unwrap_err();
    assert!(
        matches!(error, AdapterError::ProviderFailed { code } if code.as_str() == "query-identity-slang-captures-limit")
    );
}
