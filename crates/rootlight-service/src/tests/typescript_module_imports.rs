//! Relative native module imports retain physical source custody across updates.
//! The lifecycle keeps the importer unchanged while targets appear, disappear,
//! or become ambiguous, and distinguishes module selection from imported calls.

use super::*;
use rootlight_ir::{OccurrenceTarget, RelationEndpoint, TYPESCRIPT_MODULE_IMPORT_NAMESPACE};

const IMPORTS: &str = "import { value } from './events';\nimport { alias } from 'v3/currentInstance';\nimport MagicString from 'magic-string';\nexport function run() { return value(); }\n";

fn assert_bindings(document: &NormalizedIrDocument, expected: Option<&str>) {
    let mut claims = 0;
    for envelope in document
        .extensions
        .iter()
        .filter(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
    {
        let claim = rootlight_ir::decode_typescript_module_import_envelope(envelope).unwrap();
        let source = envelope.evidence.source.as_ref().unwrap();
        let site = document
            .occurrences
            .iter()
            .find(|row| {
                row.syntax_kind == "typescript.native_import.import" && row.source == *source
            })
            .unwrap();
        claims += 1;
        if claim.module == "./events" {
            match (expected, &site.target) {
                (Some(path), OccurrenceTarget::Resolved { symbol }) => {
                    let target = document
                        .entities
                        .iter()
                        .find(|row| row.id == *symbol)
                        .unwrap();
                    assert_eq!(target.kind, EntityKind::Module);
                    let file = document
                        .files
                        .iter()
                        .find(|row| {
                            target.container == Some(rootlight_ir::ContainerRef::File(row.id))
                        })
                        .unwrap();
                    assert_eq!(file.path, path);
                    let edges = document
                        .relations
                        .iter()
                        .filter(|row| {
                            row.predicate == RelationPredicate::Imports
                                && row.subject == RelationEndpoint::Occurrence(site.id)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(edges.len(), 1);
                    assert_eq!(edges[0].object, RelationEndpoint::Entity(*symbol));
                }
                (None, OccurrenceTarget::Unresolved { .. }) => {}
                _ => panic!("relative module target differs from retained inventory"),
            }
        } else {
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                "{}",
                claim.module
            );
        }
    }
    assert_eq!(claims, 3);
    assert!(
        document
            .relations
            .iter()
            .all(|row| row.predicate != RelationPredicate::Calls),
        "a module match alone cannot bind the imported function call"
    );
}

#[test]
fn typescript_relative_modules_follow_target_inventory_and_durable_reopen() {
    let fixture = TempDir::new().unwrap();
    let state = durable_test_tempdir();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    fs::create_dir_all(fixture.path().join("src/core/events")).unwrap();
    fs::create_dir_all(fixture.path().join("src/v3")).unwrap();
    fs::create_dir_all(fixture.path().join("other")).unwrap();
    fs::write(fixture.path().join("src/core/lifecycle.ts"), IMPORTS).unwrap();
    fs::write(
        fixture.path().join("other/events.ts"),
        "export function value() { return 9; }\n",
    )
    .unwrap();
    fs::write(
        fixture.path().join("src/v3/currentInstance.ts"),
        "export const alias = 1;\n",
    )
    .unwrap();
    fs::write(
        fixture.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/v3/*"]}}}"#,
    )
    .unwrap();
    let mut service = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    let mut prior = None;
    for (changed, source, expected) in [
        (
            "src/core/events.ts",
            Some("export function value() { return 1; }\n"),
            Some("src/core/events.ts"),
        ),
        (
            "src/core/events.tsx",
            Some("export function value() { return 2; }\n"),
            None,
        ),
        ("src/core/events.tsx", None, Some("src/core/events.ts")),
        ("src/core/events.ts", None, None),
        (
            "src/core/events/index.ts",
            Some("export function value() { return 3; }\n"),
            Some("src/core/events/index.ts"),
        ),
        (
            "src/core/events.d.ts",
            Some("export declare function value(): number;\n"),
            None,
        ),
        (
            "src/core/events.d.ts",
            None,
            Some("src/core/events/index.ts"),
        ),
    ] {
        let path = fixture.path().join(changed);
        if let Some(source) = source {
            fs::write(path, source).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        if let Some(prior) = prior {
            assert_ne!(receipt.generation, prior);
            assert!(
                service
                    .incremental_evidence(receipt.generation)
                    .unwrap()
                    .reused_parser_artifacts()
                    >= 1
            );
        }
        prior = Some(receipt.generation);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_bindings(snapshot.document(), expected);
        drop(snapshot);
        assert_eq!(
            service
                .index_repository(fixture.path(), &deadline())
                .unwrap()
                .generation,
            receipt.generation
        );
        let prepared = service
            .prepare_repository_with_options(
                fixture.path(),
                FirstSliceIndexOptions::clean_rebuild(FirstSliceIndexMode::Structural),
                &deadline(),
            )
            .unwrap();
        let clean = service
            .publish_prepared_with_metrics(prepared, &deadline())
            .unwrap();
        assert!(receipt.logical_snapshot.is_some());
        assert_eq!(clean.receipt().logical_snapshot, receipt.logical_snapshot);
    }
    let generation = service
        .index_repository(fixture.path(), &deadline())
        .unwrap()
        .generation;
    drop(service);
    let mut reopened = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    let snapshot = reopened.loaded_generation_snapshot(generation).unwrap();
    assert_bindings(snapshot.document(), Some("src/core/events/index.ts"));
    drop(snapshot);
    assert_eq!(
        reopened
            .index_repository(fixture.path(), &deadline())
            .unwrap()
            .generation,
        generation
    );
}

#[test]
fn typescript_module_literals_preserve_utf16_physical_ranges_and_raw_hashes() {
    let prefix = "// λ🙂\n";
    let statement = "import { value } from './events';";
    let source = format!("{prefix}{statement}\n");
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(source.encode_utf16().flat_map(u16::to_le_bytes));
    let fixture = TempDir::new().unwrap();
    fs::write(fixture.path().join("client.ts"), &bytes).unwrap();
    fs::write(
        fixture.path().join("events.ts"),
        "export const value = 1;\n",
    )
    .unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let envelope = document
        .extensions
        .iter()
        .find(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .unwrap();
    let import = rootlight_ir::decode_typescript_module_import_envelope(envelope).unwrap();
    assert_eq!(import.module, "./events");
    let literal_offset = source.find("'./events'").unwrap();
    let expected_start = 2 + source[..literal_offset].encode_utf16().count() * 2;
    assert_eq!(
        import.literal.start_byte(),
        u64::try_from(expected_start).unwrap()
    );
    assert_eq!(
        import.literal.end_byte(),
        u64::try_from(expected_start + "'./events'".encode_utf16().count() * 2).unwrap()
    );
    let import_source = envelope.evidence.source.as_ref().unwrap();
    assert_eq!(import_source.content_hash(), content_hash(&bytes));
    let site = document
        .occurrences
        .iter()
        .find(|row| row.source == *import_source && row.role == OccurrenceRole::ImportUse)
        .unwrap();
    assert_eq!(site.syntactic_text_hash, content_hash(statement.as_bytes()));
    assert!(matches!(site.target, OccurrenceTarget::Resolved { .. }));
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![import_source.clone()],
            SourceReadOptions::new()
                .with_encoding(SourceEncoding::Bytes)
                .with_context_lines_before(0)
                .with_context_lines_after(0),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        read.data.chunks[0].bytes,
        statement
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    );
}
