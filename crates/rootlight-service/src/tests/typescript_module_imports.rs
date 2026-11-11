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
        } else if claim.module == "v3/currentInstance" {
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("the fixture's source-owned paths mapping is unavailable");
            };
            let target = document
                .entities
                .iter()
                .find(|row| row.id == symbol)
                .unwrap();
            assert_eq!(target.kind, EntityKind::Module);
            let file = document
                .files
                .iter()
                .find(|row| target.container == Some(rootlight_ir::ContainerRef::File(row.id)))
                .unwrap();
            assert_eq!(file.path, "src/v3/currentInstance.ts");
            let config = document
                .files
                .iter()
                .find(|row| row.path == "tsconfig.json")
                .unwrap();
            let proof = document
                .provenance
                .iter()
                .find(|row| row.id == site.provenance)
                .unwrap();
            assert!(
                proof
                    .evidence_sources
                    .contains(config.evidence.source.as_ref().unwrap())
            );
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

fn configured_target(document: &NormalizedIrDocument, module: &str) -> Option<String> {
    let mut matches = document.extensions.iter().filter_map(|envelope| {
        if envelope.namespace != TYPESCRIPT_MODULE_IMPORT_NAMESPACE {
            return None;
        }
        let claim = rootlight_ir::decode_typescript_module_import_envelope(envelope).unwrap();
        if claim.module != module {
            return None;
        }
        let source = envelope.evidence.source.as_ref().unwrap();
        let site = document
            .occurrences
            .iter()
            .find(|row| {
                row.source == *source && row.syntax_kind == "typescript.native_import.import"
            })
            .unwrap();
        match site.target {
            OccurrenceTarget::Resolved { symbol } => {
                let target = document
                    .entities
                    .iter()
                    .find(|row| row.id == symbol)
                    .unwrap();
                assert_eq!(target.kind, EntityKind::Module);
                let file = document
                    .files
                    .iter()
                    .find(|row| target.container == Some(rootlight_ir::ContainerRef::File(row.id)))
                    .unwrap();
                assert_eq!(target.evidence.source, file.evidence.source);
                assert_eq!(
                    file.evidence.source.as_ref().unwrap().span().end_byte(),
                    file.byte_length
                );
                let config = document
                    .files
                    .iter()
                    .find(|row| row.path == "tsconfig.json")
                    .unwrap();
                let proof = document
                    .provenance
                    .iter()
                    .find(|row| row.id == site.provenance)
                    .unwrap();
                assert_eq!(
                    proof.rule.as_deref(),
                    Some("typescript-configured-module-import-v1.indexed_snapshot")
                );
                assert!(
                    proof
                        .evidence_sources
                        .contains(config.evidence.source.as_ref().unwrap())
                );
                let edges = document
                    .relations
                    .iter()
                    .filter(|row| {
                        row.predicate == RelationPredicate::Imports
                            && row.subject == RelationEndpoint::Occurrence(site.id)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].object, RelationEndpoint::Entity(symbol));
                Some(Some(file.path.clone()))
            }
            OccurrenceTarget::Unresolved { .. } => {
                assert!(
                    document
                        .relations
                        .iter()
                        .all(|row| row.predicate != RelationPredicate::Imports
                            || row.subject != RelationEndpoint::Occurrence(site.id))
                );
                Some(None)
            }
            OccurrenceTarget::Candidates { .. } => {
                panic!("configured import cannot donate spelling candidates")
            }
        }
    });
    let target = matches.next().expect("native import claim is retained");
    assert!(matches.next().is_none());
    target
}

#[test]
fn vue_original_shared_import_uses_physical_tsconfig_and_module_sources() {
    let fixture = TempDir::new().unwrap();
    for (path, bytes) in [
        (
            "tsconfig.json",
            include_bytes!("../../tests/fixtures/vue_aliases/tsconfig.json").as_slice(),
        ),
        (
            "src/core/util/next-tick.ts",
            include_bytes!("../../tests/fixtures/vue_aliases/src/core/util/next-tick.ts")
                .as_slice(),
        ),
        (
            "src/shared/util.ts",
            include_bytes!("../../tests/fixtures/vue_aliases/src/shared/util.ts").as_slice(),
        ),
    ] {
        let target = fixture.path().join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, bytes).unwrap();
    }
    let mut service = FirstSliceService::new(3).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    assert_eq!(
        configured_target(document, "shared/util"),
        Some("src/shared/util.ts".to_owned())
    );
    let next_tick = document
        .files
        .iter()
        .find(|row| row.path == "src/core/util/next-tick.ts")
        .unwrap();
    assert_eq!(
        next_tick.content_hash,
        content_hash(include_bytes!(
            "../../tests/fixtures/vue_aliases/src/core/util/next-tick.ts"
        ))
    );
    let claim = document
        .extensions
        .iter()
        .find(|row| {
            row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE
                && rootlight_ir::decode_typescript_module_import_envelope(row)
                    .unwrap()
                    .module
                    == "shared/util"
        })
        .unwrap();
    let literal = rootlight_ir::decode_typescript_module_import_envelope(claim)
        .unwrap()
        .literal;
    assert_eq!((literal.start_byte(), literal.end_byte()), (55, 68));
    let target_functions = document
        .entities
        .iter()
        .filter(|row| {
            row.kind == EntityKind::Function
                && row
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() != next_tick.id)
        })
        .map(|row| row.id)
        .collect::<BTreeSet<_>>();
    assert!(document.relations.iter().filter(|row| row.predicate == RelationPredicate::Calls && row.evidence.source.as_ref().is_some_and(|source| source.span().file() == next_tick.id)).all(|row| !matches!(row.object, RelationEndpoint::Entity(id) if target_functions.contains(&id))));
}

#[test]
fn configured_module_config_only_edits_noop_restore_and_reopen_preserve_symbol_ids() {
    const FIRST: &str = r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/first/*"]}}}"#;
    const OTHER: &str = r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/other/*"]}}}"#;
    assert_eq!(FIRST.len(), OTHER.len());
    let fixture = TempDir::new().unwrap();
    let state = durable_test_tempdir();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    write_language_fixture(
        fixture.path(),
        &[
            (
                "src/main.ts",
                "import type { Item } from 'v3/item';\nexport const written = 1;\n",
            ),
            (
                "src/first/item.ts",
                "export type Item = { first: number };\n",
            ),
            (
                "src/other/item.ts",
                "export type Item = { other: number };\n",
            ),
            ("tsconfig.json", FIRST),
        ],
    );
    let mut service = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    let mut previous = None;
    let mut ids = None;
    for (config, expected) in [
        (Some(FIRST), Some("src/first/item.ts")),
        (Some(OTHER), Some("src/other/item.ts")),
        (Some("{"), None),
        (None, None),
        (Some(FIRST), Some("src/first/item.ts")),
    ] {
        if let Some(config) = config {
            fs::write(fixture.path().join("tsconfig.json"), config).unwrap();
        } else {
            fs::remove_file(fixture.path().join("tsconfig.json")).unwrap();
        }
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        if let Some(previous) = previous {
            assert_ne!(receipt.generation, previous);
        }
        previous = Some(receipt.generation);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_eq!(
            configured_target(snapshot.document(), "v3/item"),
            expected.map(str::to_owned)
        );
        let current = snapshot
            .document()
            .entities
            .iter()
            .filter(|row| row.language == "typescript")
            .map(|row| row.id)
            .collect::<BTreeSet<_>>();
        if let Some(ids) = &ids {
            assert_eq!(&current, ids);
        } else {
            ids = Some(current);
        }
        drop(snapshot);
        assert_eq!(
            service
                .index_repository(fixture.path(), &deadline())
                .unwrap()
                .generation,
            receipt.generation
        );
        let rebuilt = service
            .prepare_repository_with_options(
                fixture.path(),
                FirstSliceIndexOptions::clean_rebuild(FirstSliceIndexMode::Structural),
                &deadline(),
            )
            .unwrap();
        let rebuilt = service
            .publish_prepared_with_metrics(rebuilt, &deadline())
            .unwrap();
        assert_eq!(rebuilt.receipt().logical_snapshot, receipt.logical_snapshot);
    }
    let last = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    drop(service);
    let mut reopened = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    let snapshot = reopened
        .loaded_generation_snapshot(last.generation)
        .unwrap();
    assert_eq!(
        configured_target(snapshot.document(), "v3/item"),
        Some("src/first/item.ts".to_owned())
    );
    drop(snapshot);
    assert_eq!(
        reopened
            .index_repository(fixture.path(), &deadline())
            .unwrap()
            .generation,
        last.generation
    );
}

#[test]
fn configured_context_host_workspace_exact_short_and_first_failure_are_preserved() {
    let fixture = TempDir::new().unwrap();
    let config = r#"{"compilerOptions":{"paths":{"v3/*":["src/*"]}}}"#;
    write_language_fixture(
        fixture.path(),
        &[
            ("tsconfig.json", config),
            ("client.ts", "import { value } from 'v3/value';\n"),
            ("src/value.ts", "export const value = 1;\n"),
        ],
    );
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let root = RepositoryRoot::open(document.repository, fixture.path()).unwrap();
    let source = RustSourceInput {
        snapshot: root
            .snapshot(
                &RelativePath::parse(Path::new("tsconfig.json")).unwrap(),
                1024,
            )
            .unwrap(),
        encoding: "utf-8".to_owned(),
        generated: false,
        origins: Vec::new(),
    };
    let expected = rootlight_resolve::TypeScriptConfigInput::workspace_bytes(
        &[rootlight_resolve::TypeScriptConfigInput::new(
            source.snapshot.file(),
            source.snapshot.content(),
        )],
        document,
    )
    .unwrap();
    for limit in [expected, expected - 1] {
        let mut admitted = 0_u64;
        let result = prepare_typescript_config_inputs(
            document,
            std::slice::from_ref(&source),
            &deadline(),
            &mut |bytes| {
                let next = admitted.checked_add(bytes).unwrap();
                if next > limit {
                    return Err(FirstSliceError::Limits);
                }
                admitted = next;
                Ok(())
            },
        );
        if limit == expected {
            assert_eq!(result.unwrap().len(), 1);
            assert_eq!(admitted, expected);
        } else {
            assert!(matches!(result, Err(FirstSliceError::Limits)));
            assert!(admitted < expected);
        }
    }
    for available in [expected, expected - 1] {
        let host = FirstSliceService::new(2).unwrap();
        let generation = GenerationId::from_bytes([0x79; 20]);
        let floor = MAX_FIRST_SLICE_GENERATION_MEMORY_BYTES
            .checked_sub(available)
            .unwrap();
        let mut reservation = host
            .reserve_generation_memory(generation, floor, PendingGenerationMemory::Reserved)
            .unwrap();
        let mut admission = generation_admission::GenerationAdmission::new(floor).unwrap();
        let result = prepare_typescript_config_inputs(
            document,
            std::slice::from_ref(&source),
            &deadline(),
            &mut |bytes| {
                admission.admit_final_workspace(bytes, &mut reservation, false, &deadline())
            },
        );
        if available == expected {
            assert_eq!(result.unwrap().len(), 1);
        } else {
            assert!(matches!(
                result,
                Err(FirstSliceError::GenerationMemoryLimit { .. })
            ));
        }
        drop(reservation);
        assert!(
            !host
                .generation_cache
                .lock()
                .unwrap()
                .reservations
                .contains_key(&generation)
        );
    }
    let excessive = (0..=rootlight_resolve::TypeScriptConfigInput::MAX_INPUTS)
        .map(|_| RustSourceInput {
            snapshot: source.snapshot.clone(),
            encoding: source.encoding.clone(),
            generated: false,
            origins: Vec::new(),
        })
        .collect::<Vec<_>>();
    let mut excessive_admission_calls = 0;
    assert!(matches!(
        prepare_typescript_config_inputs(document, &excessive, &deadline(), &mut |_| {
            excessive_admission_calls += 1;
            Ok(())
        }),
        Err(FirstSliceError::Limits)
    ));
    assert_eq!(excessive_admission_calls, 0);
    let mut calls = 0;
    assert!(matches!(
        prepare_typescript_config_inputs(
            document,
            std::slice::from_ref(&source),
            &deadline(),
            &mut |_| {
                calls += 1;
                Err(FirstSliceError::BudgetExceeded)
            }
        ),
        Err(FirstSliceError::BudgetExceeded)
    ));
    assert_eq!(calls, 1);
}

#[test]
fn configured_utf16_source_and_config_keep_independent_physical_hashes() {
    for little in [false, true] {
        let fixture = TempDir::new().unwrap();
        let source = "// λ🙂\nimport type { Item } from 'v3/item';\n";
        let config = r#"{"compilerOptions":{"paths":{"v3/*":["src/*"]}}}"#;
        let encode = |text: &str| {
            let mut bytes = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in text.encode_utf16() {
                bytes.extend_from_slice(&if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            bytes
        };
        let source_bytes = encode(source);
        let config_bytes = encode(config);
        fs::create_dir_all(fixture.path().join("src")).unwrap();
        fs::write(fixture.path().join("client.ts"), &source_bytes).unwrap();
        fs::write(fixture.path().join("tsconfig.json"), &config_bytes).unwrap();
        fs::write(
            fixture.path().join("src/item.ts"),
            "export type Item = { value: number };\n",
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
        assert_eq!(
            configured_target(document, "v3/item"),
            Some("src/item.ts".to_owned())
        );
        let client = document
            .files
            .iter()
            .find(|row| row.path == "client.ts")
            .unwrap();
        let config_file = document
            .files
            .iter()
            .find(|row| row.path == "tsconfig.json")
            .unwrap();
        assert_eq!(client.content_hash, content_hash(&source_bytes));
        assert_eq!(config_file.content_hash, content_hash(&config_bytes));
        let envelope = document
            .extensions
            .iter()
            .find(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
            .unwrap();
        let site = document
            .occurrences
            .iter()
            .find(|row| row.source == *envelope.evidence.source.as_ref().unwrap())
            .unwrap();
        assert_eq!(
            site.syntactic_text_hash,
            content_hash(b"import type { Item } from 'v3/item';")
        );
        assert_ne!(site.syntactic_text_hash, client.content_hash);
        let literal = rootlight_ir::decode_typescript_module_import_envelope(envelope)
            .unwrap()
            .literal;
        let offset = source.find("'v3/item'").unwrap();
        let start = 2 + source[..offset].encode_utf16().count() * 2;
        assert_eq!(literal.start_byte(), u64::try_from(start).unwrap());
        assert_eq!(
            literal.end_byte(),
            u64::try_from(start + "'v3/item'".encode_utf16().count() * 2).unwrap()
        );
    }
}

fn assert_inherited_import_at(
    document: &NormalizedIrDocument,
    importer: &str,
    module: &str,
    expected: Option<&str>,
    configs: &[&str],
) {
    let file = document
        .files
        .iter()
        .find(|file| file.path == importer)
        .unwrap();
    let claims: Vec<_> = document
        .extensions
        .iter()
        .filter(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .filter(|row| {
            row.evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == file.id)
        })
        .filter(|row| {
            rootlight_ir::decode_typescript_module_import_envelope(row)
                .unwrap()
                .module
                == module
        })
        .collect();
    assert_eq!(claims.len(), 1, "{importer}: {module}");
    let source = claims[0].evidence.source.as_ref().unwrap();
    let site = document
        .occurrences
        .iter()
        .find(|row| row.source == *source && row.syntax_kind == "typescript.native_import.import")
        .unwrap();
    let edges: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Imports
                && edge.subject == RelationEndpoint::Occurrence(site.id)
        })
        .collect();
    if let Some(expected) = expected {
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("inherited or directory module is unavailable: {importer}")
        };
        let target = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(target.kind, EntityKind::Module);
        let target_file = document
            .files
            .iter()
            .find(|file| target.container == Some(rootlight_ir::ContainerRef::File(file.id)))
            .unwrap();
        assert_eq!(target_file.path, expected);
        assert_eq!(target.evidence.source, target_file.evidence.source);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].object, RelationEndpoint::Entity(symbol));
        let proof = document
            .provenance
            .iter()
            .find(|row| row.id == site.provenance)
            .unwrap();
        for path in configs {
            let config = document
                .files
                .iter()
                .find(|file| file.path == *path)
                .unwrap();
            let source = config.evidence.source.as_ref().unwrap();
            assert_eq!(source.generation(), document.generation);
            assert_eq!(source.content_hash(), config.content_hash);
            assert!(
                proof.evidence_sources.contains(source),
                "missing current config: {path}"
            );
            assert!(
                proof
                    .derivation_parents
                    .contains(&rootlight_ir::FactRef::File(config.id))
            );
        }
    } else {
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        assert!(edges.is_empty());
    }
}

#[test]
fn vue_three_original_test_configs_inherit_the_root_module_mappings() {
    let fixture = TempDir::new().unwrap();
    for (path, bytes) in [
        ("tsconfig.json", include_bytes!("../../tests/fixtures/vue_aliases/tsconfig.json").as_slice()),
        ("test/tsconfig.json", include_bytes!("../../tests/fixtures/vue_aliases/test/tsconfig.json").as_slice()),
        ("packages/server-renderer/test/tsconfig.json", include_bytes!("../../tests/fixtures/vue_aliases/packages/server-renderer/test/tsconfig.json").as_slice()),
        ("packages/compiler-sfc/test/tsconfig.json", include_bytes!("../../tests/fixtures/vue_aliases/packages/compiler-sfc/test/tsconfig.json").as_slice()),
        ("test/unit/modules/vdom/patch/element.spec.ts", include_bytes!("../../tests/fixtures/vue_aliases/test/unit/modules/vdom/patch/element.spec.ts").as_slice()),
        ("src/core/vdom/vnode.ts", include_bytes!("../../tests/fixtures/vue_aliases/src/core/vdom/vnode.ts").as_slice()),
        ("packages/server-renderer/test/compile-with-webpack.ts", include_bytes!("../../tests/fixtures/vue_aliases/packages/server-renderer/test/compile-with-webpack.ts").as_slice()),
        ("packages/server-renderer/src/create-renderer.ts", include_bytes!("../../tests/fixtures/vue_aliases/packages/server-renderer/src/create-renderer.ts").as_slice()),
        ("packages/compiler-sfc/test/compileTemplate.spec.ts", include_bytes!("../../tests/fixtures/vue_aliases/packages/compiler-sfc/test/compileTemplate.spec.ts").as_slice()),
        ("src/platforms/web/entry-runtime-with-compiler.ts", include_bytes!("../../tests/fixtures/vue_aliases/src/platforms/web/entry-runtime-with-compiler.ts").as_slice()),
    ] {
        let target = fixture.path().join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, bytes).unwrap();
    }
    let mut service = FirstSliceService::new(3).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    for (path, module, target, child) in [
        (
            "test/unit/modules/vdom/patch/element.spec.ts",
            "core/vdom/vnode",
            "src/core/vdom/vnode.ts",
            "test/tsconfig.json",
        ),
        (
            "packages/server-renderer/test/compile-with-webpack.ts",
            "server/create-renderer",
            "packages/server-renderer/src/create-renderer.ts",
            "packages/server-renderer/test/tsconfig.json",
        ),
        (
            "packages/compiler-sfc/test/compileTemplate.spec.ts",
            "vue",
            "src/platforms/web/entry-runtime-with-compiler.ts",
            "packages/compiler-sfc/test/tsconfig.json",
        ),
    ] {
        assert_inherited_import_at(
            snapshot.document(),
            path,
            module,
            Some(target),
            &[child, "tsconfig.json"],
        );
    }
    assert_eq!(
        service
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        receipt
    );
}

#[test]
fn inherited_config_only_remap_cycle_removal_restore_and_reopen_retract_stale_edges() {
    const FIRST: &str = r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/first/*"]}}}"#;
    const OTHER: &str = r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/other/*"]}}}"#;
    const CHILD: &str = r#"{"extends":"../tsconfig.json","compilerOptions":{"types":["node"]}}"#;
    let fixture = TempDir::new().unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    write_language_fixture(
        fixture.path(),
        &[
            (
                "test/main.ts",
                "import type {Item} from 'v3/item';\nexport const written = 1;\n",
            ),
            (
                "src/first/item.ts",
                "export type Item = { first: number };\n",
            ),
            (
                "src/other/item.ts",
                "export type Item = { other: number };\n",
            ),
            ("tsconfig.json", FIRST),
            ("test/tsconfig.json", CHILD),
        ],
    );
    let mut service = FirstSliceService::new_durable(16, paths.state_dir(), &deadline()).unwrap();
    let mut ids = None;
    let mut receipts = Vec::new();
    for (root, child, expected) in [
        (Some(FIRST), CHILD, Some("src/first/item.ts")),
        (Some(OTHER), CHILD, Some("src/other/item.ts")),
        (Some(OTHER), r#"{"extends":"./tsconfig.json"}"#, None),
        (None, CHILD, None),
        (Some(FIRST), CHILD, Some("src/first/item.ts")),
    ] {
        if let Some(root) = root {
            fs::write(fixture.path().join("tsconfig.json"), root).unwrap();
        } else {
            fs::remove_file(fixture.path().join("tsconfig.json")).unwrap();
        }
        fs::write(fixture.path().join("test/tsconfig.json"), child).unwrap();
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_inherited_import_at(
            snapshot.document(),
            "test/main.ts",
            "v3/item",
            expected,
            &["test/tsconfig.json", "tsconfig.json"],
        );
        let current: BTreeSet<_> = snapshot
            .document()
            .entities
            .iter()
            .filter(|entity| entity.language == "typescript")
            .map(|entity| entity.id)
            .collect();
        if let Some(ids) = &ids {
            assert_eq!(&current, ids);
        } else {
            ids = Some(current);
        }
        drop(snapshot);
        assert_eq!(
            service
                .index_repository(fixture.path(), &deadline())
                .unwrap(),
            receipt
        );
        let rebuilt = service
            .prepare_repository_with_options(
                fixture.path(),
                FirstSliceIndexOptions::clean_rebuild(FirstSliceIndexMode::Structural),
                &deadline(),
            )
            .unwrap();
        let rebuilt = service
            .publish_prepared_with_metrics(rebuilt, &deadline())
            .unwrap();
        assert_eq!(rebuilt.receipt().logical_snapshot, receipt.logical_snapshot);
        receipts.push((receipt, expected));
    }
    let last = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    drop(service);
    let mut reopened = FirstSliceService::new_durable(16, paths.state_dir(), &deadline()).unwrap();
    for (receipt, expected) in &receipts {
        let snapshot = reopened
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_inherited_import_at(
            snapshot.document(),
            "test/main.ts",
            "v3/item",
            *expected,
            &["test/tsconfig.json", "tsconfig.json"],
        );
    }
    assert_eq!(
        reopened
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        last
    );
}

#[test]
fn vue_original_dot_imports_select_only_their_physical_directory_modules() {
    for (importer, source, target, target_bytes, literal_offset) in [
        (
            "packages/server-renderer/types/test.ts",
            include_bytes!(
                "../../tests/fixtures/vue_aliases/packages/server-renderer/types/test.ts"
            )
            .as_slice(),
            "packages/server-renderer/types/index.d.ts",
            include_bytes!(
                "../../tests/fixtures/vue_aliases/packages/server-renderer/types/index.d.ts"
            )
            .as_slice(),
            288_usize,
        ),
        (
            "packages/template-compiler/types/test.ts",
            include_bytes!(
                "../../tests/fixtures/vue_aliases/packages/template-compiler/types/test.ts"
            )
            .as_slice(),
            "packages/template-compiler/types/index.d.ts",
            include_bytes!(
                "../../tests/fixtures/vue_aliases/packages/template-compiler/types/index.d.ts"
            )
            .as_slice(),
            167_usize,
        ),
    ] {
        let fixture = TempDir::new().unwrap();
        for (path, bytes) in [(importer, source), (target, target_bytes)] {
            let path = fixture.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mut service = FirstSliceService::new(2).unwrap();
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_inherited_import_at(snapshot.document(), importer, ".", Some(target), &[]);
        assert_eq!(&source[literal_offset..literal_offset + 3], b"'.'");
        let file = snapshot
            .document()
            .files
            .iter()
            .find(|file| file.path == importer)
            .unwrap();
        assert_eq!(file.content_hash, content_hash(source));
        let claim = snapshot
            .document()
            .extensions
            .iter()
            .filter(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
            .filter(|row| {
                row.evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == file.id)
            })
            .map(|row| rootlight_ir::decode_typescript_module_import_envelope(row).unwrap())
            .find(|claim| claim.module == ".")
            .unwrap();
        assert_eq!(
            claim.literal.start_byte(),
            u64::try_from(literal_offset).unwrap()
        );
        assert_eq!(
            claim.literal.end_byte(),
            u64::try_from(literal_offset + 3).unwrap()
        );
    }
}
