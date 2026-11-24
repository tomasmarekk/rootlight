//! EditorConfig retains written declarations and value evidence through the service.
//! The path-dependent setting cascade remains explicit bounded coverage.

use super::*;

const ORIGINAL: &[u8] =
    include_bytes!("../../../rootlight-discovery/tests/fixtures/editorconfig/vue.editorconfig");

fn assert_original_generation(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    physical: &[u8],
) -> BTreeSet<SymbolId> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == ".editorconfig")
        .unwrap();
    assert_eq!(file.language, "ini");
    assert_eq!(file.content_hash, content_hash(physical));
    assert_eq!(file.byte_length, u64::try_from(physical.len()).unwrap());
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
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].reference, whole);
    assert_eq!(read.data.chunks[0].bytes, physical);
    let belongs = |entity: &&rootlight_ir::EntityRecord| {
        entity.language == "ini"
            && entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == file.id)
    };
    let sections: Vec<_> = document
        .entities
        .iter()
        .filter(belongs)
        .filter(|entity| entity.kind == EntityKind::DocumentSection)
        .collect();
    assert_eq!(sections.len(), 2);
    for name in ["*", "*.md"] {
        assert!(
            sections
                .iter()
                .any(|section| section.canonical_name == name)
        );
    }
    let fields: Vec<_> = document
        .entities
        .iter()
        .filter(belongs)
        .filter(|entity| entity.kind == EntityKind::Field)
        .collect();
    assert_eq!(fields.len(), 9);
    let mut ids = BTreeSet::new();
    for field in fields {
        let definitions: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: field.id })
            })
            .collect();
        assert_eq!(definitions.len(), 1);
        let definition = definitions[0];
        assert_eq!(definition.source.repository(), receipt.repository);
        assert_eq!(definition.source.generation(), receipt.generation);
        assert_eq!(definition.source.content_hash(), file.content_hash);
        let span = definition.source.span();
        let written = &physical[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        assert_eq!(written, field.canonical_name.as_bytes());
        assert_eq!(definition.syntactic_text_hash, content_hash(written));
        let found = service
            .code_locate(
                receipt.generation,
                field.canonical_name.clone(),
                LocateMode::Exact,
                32,
                0,
                &deadline(),
            )
            .unwrap();
        assert!(
            found
                .data
                .hits
                .iter()
                .any(|hit| hit.path == ".editorconfig" && hit.symbol == Some(field.id))
        );
        ids.insert(field.id);
    }
    let value_occurrences = document
        .occurrences
        .iter()
        .filter(|site| {
            site.source.span().file() == file.id && site.role == OccurrenceRole::StringEvidence
        })
        .collect::<Vec<_>>();
    assert_eq!(value_occurrences.len(), 9);
    assert!(value_occurrences.iter().all(|site| {
        let span = site.source.span();
        let value = &physical[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()];
        site.syntax_kind == "ini.editorconfig_value.string"
            && site.enclosing.is_some_and(|owner| ids.contains(&owner))
            && site.target
                == (OccurrenceTarget::Unresolved {
                    text_hash: content_hash(value),
                })
    }));
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|gap| gap.source.span().file() == file.id
                && gap.detail == "editorconfig-settings-not-analyzed")
            .count(),
        1
    );
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.source.span().file() == file.id && gap.detail == "ini-value-semantics-not-analyzed"
    }));
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.source.span().file() == file.id && gap.detail == "unsupported-language")
    );
    assert!(!document.relations.iter().any(|edge| {
        matches!(
            edge.predicate,
            RelationPredicate::Calls | RelationPredicate::Imports
        ) && edge
            .evidence
            .source
            .as_ref()
            .is_some_and(|source| source.span().file() == file.id)
    }));
    ids
}

#[test]
fn original_editorconfig_keys_and_raw_source_survive_noop_edit_restore_reopen() {
    let fixture = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let path = fixture.path().join(".editorconfig");
    fs::write(&path, ORIGINAL).unwrap();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &deadline()).unwrap();
    let first = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let ids = assert_original_generation(&service, &first, ORIGINAL);
    assert_eq!(
        service
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        first
    );
    let changed = std::str::from_utf8(ORIGINAL)
        .unwrap()
        .replace("indent_size = 2", "indent_size = 4")
        .into_bytes();
    assert_ne!(changed, ORIGINAL);
    fs::write(&path, &changed).unwrap();
    let updated = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_ne!(first.generation, updated.generation);
    assert_eq!(
        assert_original_generation(&service, &updated, &changed),
        ids
    );
    fs::write(&path, ORIGINAL).unwrap();
    let restored = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_ne!(updated.generation, restored.generation);
    assert_eq!(
        assert_original_generation(&service, &restored, ORIGINAL),
        ids
    );
    drop(service);
    fs::write(&path, b"changed after publication\n").unwrap();
    let reopened = FirstSliceService::new_durable(4, paths.state_dir(), &deadline()).unwrap();
    for (receipt, bytes) in [
        (&first, ORIGINAL),
        (&updated, changed.as_slice()),
        (&restored, ORIGINAL),
    ] {
        assert_eq!(assert_original_generation(&reopened, receipt, bytes), ids);
    }
}

#[test]
fn editorconfig_unproved_globs_and_malformed_headers_keep_scoped_gaps() {
    for header in ["[*.{js,ts}]", "[[ab].rs]", "[broken"] {
        let fixture = TempDir::new().unwrap();
        let source =
            format!("# comment_decoy=0\n{header}\nphantom=1\n[good]\nactual=2 # value_decoy=3\n");
        fs::write(fixture.path().join(".editorconfig"), source.as_bytes()).unwrap();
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
            .find(|file| file.path == ".editorconfig")
            .unwrap();
        assert_eq!(file.language, "ini");
        assert_eq!(file.content_hash, content_hash(source.as_bytes()));
        let fields: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.language == "ini")
            .map(|entity| entity.canonical_name.as_str())
            .collect();
        assert_eq!(fields, ["actual"]);
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "ini-section-header-parse-error"
                    && gap.source.span().file() == file.id)
        );
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "ini-statement-not-analyzed"
                    && gap.source.span().file() == file.id)
        );
    }
}

#[test]
fn editorconfig_explicit_configuration_wins_and_backup_names_stay_unknown() {
    let fixture = TempDir::new().unwrap();
    fs::write(fixture.path().join(".editorconfig"), b"{\"root\":true}\n").unwrap();
    fs::write(fixture.path().join(".editorconfig.bak"), ORIGINAL).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let config = "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'.editorconfig'='json'\n";
    let mut service = FirstSliceService::new_durable_with_policy(
        FirstSliceStoragePolicy::resolve_user_config(Some(config), 2).unwrap(),
        paths.state_dir(),
        &deadline(),
    )
    .unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    assert_eq!(
        document
            .files
            .iter()
            .find(|file| file.path == ".editorconfig")
            .unwrap()
            .language,
        "json"
    );
    assert_eq!(
        document
            .files
            .iter()
            .find(|file| file.path == ".editorconfig.bak")
            .unwrap()
            .language,
        "unknown"
    );
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.language == "ini")
    );
    assert!(
        document
            .entities
            .iter()
            .any(|entity| entity.language == "json"
                && entity.kind == EntityKind::Property
                && entity.display_name == "root")
    );
}
