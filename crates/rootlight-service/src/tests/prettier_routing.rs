//! Prettier configuration uses the existing native YAML and public query path.
//! Physical source identity survives no-op, edits, restore and durable reopening;
//! selecting a source syntax does not evaluate Prettier options or their effects.

use super::*;

const ORIGINAL: &[u8] =
    include_bytes!("../../../rootlight-discovery/tests/fixtures/prettier/vue.prettierrc");
const KEYS: &[(&str, &str)] = &[
    ("semi", "semi"),
    ("singleQuote", "singleQuote"),
    ("printWidth", "printWidth"),
    ("trailingComma", "trailingComma"),
    ("arrowParens", "arrowParens"),
];

fn assert_yaml_generation(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    path: &str,
    physical: &[u8],
    keys: &[(&str, &str)],
) -> BTreeSet<SymbolId> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    assert_eq!(file.language, "yaml");
    assert_eq!(file.content_hash, content_hash(physical));
    assert_eq!(file.byte_length, u64::try_from(physical.len()).unwrap());
    let options = SourceReadOptions::new()
        .with_context_lines_before(0)
        .with_context_lines_after(0)
        .with_encoding(SourceEncoding::Bytes);
    let whole = SourceRef::new(
        receipt.repository,
        receipt.generation,
        SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
        file.content_hash,
        None,
    );
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![whole.clone()],
            options,
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].reference, whole);
    assert_eq!(read.data.chunks[0].bytes, physical);
    let belongs = |entity: &&rootlight_ir::EntityRecord| {
        entity.language == "yaml"
            && entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == file.id)
    };
    let module = document
        .entities
        .iter()
        .filter(belongs)
        .find(|entity| entity.kind == EntityKind::Module && entity.canonical_name == path)
        .unwrap();
    assert_eq!(
        document
            .entities
            .iter()
            .filter(belongs)
            .filter(|entity| entity.kind == EntityKind::Property)
            .count(),
        keys.len()
    );
    let mut ids = BTreeSet::new();
    for &(name, written) in keys {
        let entity = document
            .entities
            .iter()
            .filter(belongs)
            .find(|entity| {
                entity.kind == EntityKind::Property
                    && entity.canonical_name == format!("str:\"{name}\"")
            })
            .unwrap();
        let located = service
            .code_locate(
                receipt.generation,
                name.to_owned(),
                LocateMode::Exact,
                16,
                0,
                &deadline(),
            )
            .unwrap();
        assert!(
            located
                .data
                .hits
                .iter()
                .any(|hit| hit.path == path && hit.symbol == Some(entity.id))
        );
        let definition = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
            })
            .unwrap();
        assert_eq!(definition.source.generation(), receipt.generation);
        assert_eq!(definition.source.repository(), receipt.repository);
        assert_eq!(definition.source.content_hash(), content_hash(physical));
        assert_eq!(
            definition.syntactic_text_hash,
            content_hash(written.as_bytes())
        );
        let expected = match file.encoding.as_str() {
            "utf-8" => written.as_bytes().to_vec(),
            "utf-16le" => written.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            "utf-16be" => written.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            other => panic!("unexpected test encoding: {other}"),
        };
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![definition.source.clone()],
                options,
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks[0].bytes, expected);
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(module.id)
                && edge.object == RelationEndpoint::Entity(entity.id)
        }));
        ids.insert(entity.id);
    }
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.source.span().file() == file.id && gap.detail == "unsupported-language"
    }));
    ids
}

#[test]
fn original_vue_prettier_yaml_survives_noop_edit_restore_and_reopen() {
    let fixture = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let path = fixture.path().join(".prettierrc");
    fs::write(&path, ORIGINAL).unwrap();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &deadline()).unwrap();
    let first = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let ids = assert_yaml_generation(&service, &first, ".prettierrc", ORIGINAL, KEYS);
    assert_eq!(ids.len(), 5);
    assert_eq!(
        service
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        first
    );
    let changed = std::str::from_utf8(ORIGINAL)
        .unwrap()
        .replace("printWidth: 80", "printWidth: 88")
        .into_bytes();
    assert_ne!(changed, ORIGINAL);
    fs::write(&path, &changed).unwrap();
    let updated = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_ne!(first.generation, updated.generation);
    assert_eq!(
        assert_yaml_generation(&service, &updated, ".prettierrc", &changed, KEYS),
        ids
    );
    fs::write(&path, ORIGINAL).unwrap();
    let restored = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_ne!(updated.generation, restored.generation);
    assert_eq!(
        assert_yaml_generation(&service, &restored, ".prettierrc", ORIGINAL, KEYS),
        ids
    );
    assert_eq!(
        service
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        restored
    );
    drop(service);
    fs::write(&path, b"live file changed after publication\n").unwrap();
    let reopened = FirstSliceService::new_durable(4, paths.state_dir(), &deadline()).unwrap();
    for (receipt, bytes) in [
        (&first, ORIGINAL),
        (&updated, changed.as_slice()),
        (&restored, ORIGINAL),
    ] {
        assert_eq!(
            assert_yaml_generation(&reopened, receipt, ".prettierrc", bytes, KEYS),
            ids
        );
    }
}

#[test]
fn prettier_utf16_routes_preserve_raw_hash_and_decoded_written_name_hash() {
    let text = "semi: false\nλkey: '😀'\n";
    for little in [true, false] {
        let fixture = TempDir::new().unwrap();
        let mut physical = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for unit in text.encode_utf16() {
            physical.extend_from_slice(&if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        fs::write(fixture.path().join(".prettierrc"), &physical).unwrap();
        let mut service = FirstSliceService::new(2).unwrap();
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        assert_ne!(content_hash(&physical), content_hash(text.as_bytes()));
        assert_eq!(
            assert_yaml_generation(
                &service,
                &receipt,
                ".prettierrc",
                &physical,
                &[("semi", "semi"), ("λkey", "λkey")]
            )
            .len(),
            2
        );
    }
}

#[test]
fn prettier_json_flow_and_explicit_json_configuration_keep_distinct_routes() {
    let fixture = TempDir::new().unwrap();
    fs::create_dir(fixture.path().join("forced")).unwrap();
    let source = b"{\"semi\":false}\n";
    fs::write(fixture.path().join(".prettierrc"), source).unwrap();
    fs::write(fixture.path().join("forced/.prettierrc"), source).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let config = "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'forced/.prettierrc'='json'\n";
    let mut service = FirstSliceService::new_durable_with_policy(
        FirstSliceStoragePolicy::resolve_user_config(Some(config), 3).unwrap(),
        paths.state_dir(),
        &deadline(),
    )
    .unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_eq!(
        assert_yaml_generation(
            &service,
            &receipt,
            ".prettierrc",
            source,
            &[("semi", "\"semi\"")]
        )
        .len(),
        1
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let forced = document
        .files
        .iter()
        .find(|file| file.path == "forced/.prettierrc")
        .unwrap();
    assert_eq!(forced.language, "json");
    assert_eq!(forced.content_hash, content_hash(source));
    assert!(document.entities.iter().any(|entity| {
        entity.kind == EntityKind::Property
            && entity.language == "json"
            && entity.display_name == "semi"
            && entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|reference| reference.span().file() == forced.id)
    }));
    assert!(!document.entities.iter().any(|entity| {
        entity.language == "yaml"
            && entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|reference| reference.span().file() == forced.id)
    }));
}

#[test]
fn malformed_prettier_yaml_keeps_source_and_parse_uncertainty() {
    let fixture = TempDir::new().unwrap();
    let source = b"semi: [unfinished\n";
    fs::write(fixture.path().join(".prettierrc"), source).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == ".prettierrc")
        .unwrap();
    assert_eq!(file.language, "yaml");
    assert_eq!(file.content_hash, content_hash(source));
    assert!(
        document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-error-recovery")
    );
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.reason == SkippedRegionReason::ParseError)
    );
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "unsupported-language")
    );
    let read = service
        .source_read(
            receipt.generation,
            vec![file.evidence.source.clone().unwrap()],
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks[0].bytes, source);
}

#[test]
fn prettier_filename_discovery_revision_invalidates_predecessor_provider_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let predecessor = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.119",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        language_disposition_provider_seed(),
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.120");
    assert_ne!(first_slice_provider_set_hash().unwrap(), predecessor);
}
