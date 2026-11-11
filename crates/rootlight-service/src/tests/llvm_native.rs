//! Normal LLVM routing publishes source-exact written owners and bounded coverage.
//! Revision tests isolate one provider input without rewriting historical recipes.

use super::*;
use rootlight_ir::{EntityKind, OccurrenceRole, OccurrenceTarget, RelationPredicate};

#[test]
fn normal_llvm_route_publishes_definition_and_external_declaration() {
    let repository = TempDir::new().unwrap();
    let raw = b"declare i32 @external(ptr)\ndefine i32 @entry(ptr %p) {\n %r = call i32 @external(ptr %p)\n ret i32 %r\n}\n";
    fs::write(repository.path().join("written.LL"), raw).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(repository.path(), &deadline())
        .unwrap();
    assert_eq!(receipt.indexed_files, 1);
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == "written.LL")
        .unwrap();
    assert_eq!(file.language, "llvm");
    assert_eq!(file.content_hash, content_hash(raw));
    let source = file.evidence.source.clone().unwrap();
    let file_id = file.id;
    for (name, role) in [
        ("@entry", OccurrenceRole::Definition),
        ("@external", OccurrenceRole::Declaration),
    ] {
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
            .unwrap();
        assert_eq!(entity.language, "llvm");
        let occurrences: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| site.target == OccurrenceTarget::Resolved { symbol: entity.id })
            .collect();
        assert_eq!(occurrences.len(), 1);
        assert_eq!(occurrences[0].role, role);
        let span = occurrences[0].source.span();
        assert_eq!(
            &raw[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            name.as_bytes()
        );
    }
    assert!(
        document
            .relations
            .iter()
            .all(|edge| edge.predicate == RelationPredicate::Contains)
    );
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::CallSite)
    );
    drop(snapshot);
    let read = service
        .source_read(receipt.generation, vec![source], &deadline())
        .unwrap();
    assert_eq!(read.data.chunks[0].bytes, raw);
    assert_eq!(read.data.chunks[0].language, "llvm");
    let coverage = service
        .source_file_coverage_until(receipt.generation, file_id, &deadline())
        .unwrap();
    assert_eq!(coverage.tier, AnalysisTier::TierD);
    assert_ne!(coverage.status, CoverageStatus::Complete);
    let repeated = service
        .index_repository(repository.path(), &deadline())
        .unwrap();
    assert_eq!(repeated.generation, receipt.generation);
}

fn provider_hash(parser: ContentHash, disposition: &[u8]) -> ContentHash {
    hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        disposition,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap()
}

#[test]
fn llvm_written_owners_invalidate_only_the_preceding_analyzer_input() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/404",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous_parser);
    assert_ne!(
        first_slice_provider_set_hash().unwrap(),
        provider_hash(previous_parser, LANGUAGE_DISPOSITION_PROVIDER_SEED)
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/410"
    );
}

#[test]
fn llvm_route_invalidation_keeps_current_parser_and_discovery_inputs_fixed() {
    let current_parser = first_slice_parser_provider_hash().unwrap();
    let previous = provider_hash(
        current_parser,
        b"rootlight.first-slice.language-disposition/23",
    );
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.120");
}
