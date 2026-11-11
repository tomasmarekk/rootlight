//! Header-qualified snapshots reuse JavaScript source facts and durable identities.

use super::*;

const SCRIPT: &[u8] = include_bytes!(
    "../../../rootlight-discovery/tests/fixtures/javascript_snapshots/compileScript.spec.ts.snap"
);
const CSS: &[u8] = include_bytes!(
    "../../../rootlight-discovery/tests/fixtures/javascript_snapshots/cssVars.spec.ts.snap"
);

fn assert_snapshot(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    path: &str,
    physical: &[u8],
    language: &str,
) -> Option<SymbolId> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    assert_eq!(file.language, language);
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
                .with_encoding(SourceEncoding::Bytes)
                .with_context_lines_before(0)
                .with_context_lines_after(0),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks[0].reference, whole);
    assert_eq!(read.data.chunks[0].bytes, physical);
    let owned = |entity: &&rootlight_ir::EntityRecord| {
        entity
            .evidence
            .source
            .as_ref()
            .is_some_and(|source| source.span().file() == file.id)
    };
    if language == "unknown" {
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.source.span().file() == file.id
                    && gap.detail == "unsupported-language")
        );
        return None;
    }
    if language != "javascript" {
        return None;
    }
    let modules: Vec<_> = document
        .entities
        .iter()
        .filter(owned)
        .filter(|entity| entity.kind == EntityKind::Module && entity.language == "javascript")
        .collect();
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0].canonical_name, path);
    assert!(
        document
            .entities
            .iter()
            .filter(owned)
            .all(|entity| matches!(entity.kind, EntityKind::File | EntityKind::Module))
    );
    assert!(document.occurrences.iter().any(|occurrence| occurrence.role
        == OccurrenceRole::StringEvidence
        && occurrence.source.span().file() == file.id));
    assert!(!document.occurrences.iter().any(|occurrence| matches!(
        occurrence.role,
        OccurrenceRole::CallSite | OccurrenceRole::ImportUse
    ) && occurrence.source.span().file()
        == file.id));
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.source.span().file() == file.id && gap.detail == "unsupported-language")
    );
    Some(modules[0].id)
}

#[test]
fn original_snapshot_strings_survive_noop_edit_route_retraction_restore_and_reopen() {
    let fixture = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let path = fixture.path().join("compileScript.spec.ts.snap");
    fs::write(&path, SCRIPT).unwrap();
    fs::write(fixture.path().join("cssVars.spec.ts.snap"), CSS).unwrap();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &deadline()).unwrap();
    let first = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let id = assert_snapshot(
        &service,
        &first,
        "compileScript.spec.ts.snap",
        SCRIPT,
        "javascript",
    );
    assert_snapshot(&service, &first, "cssVars.spec.ts.snap", CSS, "javascript");
    assert_eq!(
        service
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        first
    );
    let changed = std::str::from_utf8(SCRIPT)
        .unwrap()
        .replace("FooBar", "FooBaz")
        .into_bytes();
    assert_ne!(changed, SCRIPT);
    fs::write(&path, &changed).unwrap();
    let edited = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(
        assert_snapshot(
            &service,
            &edited,
            "compileScript.spec.ts.snap",
            &changed,
            "javascript"
        ),
        id
    );
    let unknown = b"unclassified snapshot data\n";
    fs::write(&path, unknown).unwrap();
    let removed = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_snapshot(
        &service,
        &removed,
        "compileScript.spec.ts.snap",
        unknown,
        "unknown",
    );
    fs::write(&path, SCRIPT).unwrap();
    let restored = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_eq!(
        assert_snapshot(
            &service,
            &restored,
            "compileScript.spec.ts.snap",
            SCRIPT,
            "javascript"
        ),
        id
    );
    assert_eq!(
        service
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        restored
    );
    drop(service);
    fs::write(&path, b"changed after publication\n").unwrap();
    let reopened = FirstSliceService::new_durable(4, paths.state_dir(), &deadline()).unwrap();
    for (receipt, bytes, language) in [
        (&first, SCRIPT, "javascript"),
        (&edited, changed.as_slice(), "javascript"),
        (&removed, unknown.as_slice(), "unknown"),
        (&restored, SCRIPT, "javascript"),
    ] {
        assert_eq!(
            assert_snapshot(
                &reopened,
                receipt,
                "compileScript.spec.ts.snap",
                bytes,
                language
            ),
            (language == "javascript").then_some(id.unwrap())
        );
    }
}

#[test]
fn snapshot_bom_and_utf16_keep_physical_source_hashes() {
    let text = "// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html\nexports[`key 1`] = `λ😀`;\n";
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend_from_slice(text.as_bytes());
    let mut le = vec![0xff, 0xfe];
    le.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let mut be = vec![0xfe, 0xff];
    be.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
    for source in [bom, le, be] {
        let fixture = TempDir::new().unwrap();
        fs::write(fixture.path().join("encoded.snap"), &source).unwrap();
        let mut service = FirstSliceService::new(2).unwrap();
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        assert_ne!(content_hash(&source), content_hash(text.as_bytes()));
        assert_snapshot(&service, &receipt, "encoded.snap", &source, "javascript");
    }
}

#[test]
fn snapshot_configuration_unknown_decoys_and_malformed_javascript_keep_distinct_routes() {
    let fixture = TempDir::new().unwrap();
    fs::write(fixture.path().join("forced.snap"), b"{\"forced\":true}\n").unwrap();
    fs::write(
        fixture.path().join("unknown.snap"),
        b"exports[`key`] = `text`;\n",
    )
    .unwrap();
    fs::write(fixture.path().join("foreign.snap"), b"// Vitest Snapshot v2, https://vitest.dev/guide/snapshot.html\nexports[`key`] = `text`;\n").unwrap();
    fs::write(fixture.path().join("backup.snap.bak"), CSS).unwrap();
    let malformed = b"// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html\nexports[`broken`] = `unterminated";
    fs::write(fixture.path().join("malformed.snap"), malformed).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let config = "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'forced.snap'='json'\n";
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
    for (path, language) in [
        ("forced.snap", "json"),
        ("unknown.snap", "unknown"),
        ("foreign.snap", "unknown"),
        ("backup.snap.bak", "unknown"),
        ("malformed.snap", "javascript"),
    ] {
        assert_eq!(
            document
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap()
                .language,
            language
        );
    }
    let malformed_file = document
        .files
        .iter()
        .find(|file| file.path == "malformed.snap")
        .unwrap();
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.source.span().file() == malformed_file.id
                && gap.reason == SkippedRegionReason::ParseError)
    );
    assert!(
        document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-error-recovery")
    );
}

#[test]
fn snapshot_discovery_revision_invalidates_the_exact_preceding_provider_context() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let predecessor = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.120",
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
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_ne!(first_slice_provider_set_hash().unwrap(), predecessor);
}

#[test]
fn non_snapshot_shebang_and_existing_content_routes_keep_their_prior_authority() {
    let fixture = TempDir::new().unwrap();
    let cases = [
        (
            "python.snap",
            "python",
            b"#!/usr/bin/env python3\ndef retained_python():\n    return 1\n".as_slice(),
        ),
        (
            "bash.snap",
            "bash",
            b"#!/usr/bin/env bash\nretained_bash() { :; }\n".as_slice(),
        ),
        ("rust.snap", "rust", b"pub struct Unit;\n".as_slice()),
    ];
    for (path, _, bytes) in cases {
        fs::write(fixture.path().join(path), bytes).unwrap();
    }
    fs::write(
        fixture.path().join("unqualified_js.snap"),
        b"export function not_a_snapshot() {}\n",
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
    let unqualified = document
        .files
        .iter()
        .find(|file| file.path == "unqualified_js.snap")
        .unwrap();
    assert_eq!(unqualified.language, "unknown");
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.source.span().file() == unqualified.id
                && gap.detail == "unsupported-language")
    );
    for (path, language, bytes) in cases {
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_eq!(file.language, language);
        assert_eq!(file.content_hash, content_hash(bytes));
        if language == "rust" {
            let input = ManifestInput {
                file: file.id,
                path: path.to_owned(),
                content_hash: content_hash(bytes),
                bytes: u64::try_from(bytes.len()).unwrap(),
                encoding: "utf-8".to_owned(),
                class: rootlight_discovery::InputClass::Source,
                language_signals: vec![rootlight_discovery::LanguageSignal {
                    language: "rust".to_owned(),
                    evidence: LanguageEvidence::Content,
                }],
                project_language_witnesses: Vec::new(),
                decisive_rule: None,
            };
            // Existing generic Rust content is detected but has no native route.
            assert_eq!(detected_source_language(&input), Some("rust"));
            assert_eq!(source_language_route(&input, &service.analyzers), None);
        } else {
            assert!(document.entities.iter().any(|entity| {
                entity.kind == EntityKind::Module
                    && entity.language == language
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == file.id)
            }));
            assert!(
                !document
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.source.span().file() == file.id
                        && gap.detail == "unsupported-language")
            );
        }
    }
}
