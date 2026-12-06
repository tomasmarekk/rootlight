//! Dormant Python sources and uv lockfiles retain exact bytes through native routing.
//! Complete licensed corpus inputs cover script-only, multiline and TensorFlow-named
//! source without executing imports or treating arbitrary text as an executable file.

use std::{
    fs,
    time::{Duration, Instant},
};

use rootlight_cancel::Cancellation;
use rootlight_ids::content_hash;
use rootlight_ir::{
    EntityKind, NormalizedIrDocument, OccurrenceRole, OccurrenceTarget, RelationEndpoint,
    RelationPredicate, SourceRef, SourceSpan,
};
use rootlight_runtime::RuntimePaths;
use rootlight_service::{
    FirstSliceBudget, FirstSliceIndexReceipt, FirstSliceService, FirstSliceStoragePolicy,
    SourceReadOptions,
};

const GAUSSIAN: &[u8] =
    include_bytes!("fixtures/python-source-routing/gaussian_naive_bayes.py.broken.txt");
const FUZZY: &[u8] =
    include_bytes!("fixtures/python-source-routing/fuzzy_operations.py.DISABLED.txt");
const QUANTUM: &[u8] =
    include_bytes!("fixtures/python-source-routing/q_full_adder.py.DISABLED.txt");
const GAN: &[u8] = include_bytes!("fixtures/python-source-routing/gan.py_tf");
const UV_LOCK: &[u8] = include_bytes!("fixtures/python-source-routing/uv.lock");

fn deadline() -> Cancellation {
    Cancellation::with_deadline(Instant::now().checked_add(Duration::from_secs(30)).unwrap())
}

fn corpus_index_deadline() -> Cancellation {
    // Both uv.lock indexing fixtures can run concurrently on a shared runner.
    Cancellation::with_deadline(Instant::now() + Duration::from_secs(120))
}

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

fn inspect(service: &FirstSliceService, receipt: &FirstSliceIndexReceipt) -> NormalizedIrDocument {
    service
        .inspect_generation(
            receipt.repository,
            Some(receipt.generation),
            &deadline(),
            |snapshot| snapshot.document().clone(),
        )
        .unwrap()
}

fn assert_source(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    path: &str,
    bytes: &[u8],
    language: &str,
) {
    let document = inspect(service, receipt);
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    assert_eq!(file.language, language, "{path}");
    assert_eq!(file.content_hash, content_hash(bytes));
    assert_eq!(file.byte_length, u64::try_from(bytes.len()).unwrap());
    let source = file.evidence.source.as_ref().unwrap();
    assert_eq!(source.repository(), receipt.repository);
    assert_eq!(source.generation(), receipt.generation);
    let text = std::str::from_utf8(bytes).unwrap();
    let mut actual = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        let mut end = (start + 32 * 1024).min(bytes.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let reference = SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(
                file.id,
                u64::try_from(start).unwrap(),
                u64::try_from(end).unwrap(),
            )
            .unwrap(),
            file.content_hash,
            None,
        );
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![reference.clone()],
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, reference);
        assert_eq!(read.data.chunks[0].language, language);
        assert_eq!(read.data.chunks[0].bytes, bytes[start..end]);
        actual.extend_from_slice(&read.data.chunks[0].bytes);
        start = end;
    }
    assert_eq!(start, bytes.len());
    assert_eq!(actual, bytes);
    assert_eq!(content_hash(&actual), file.content_hash);
}

fn assert_native(document: &NormalizedIrDocument, path: &str, language: &str) {
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    let parser = document
        .provenance
        .iter()
        .find(|parser| parser.id == file.provenance)
        .unwrap();
    assert_eq!(parser.language, language, "{path}");
    assert!(
        parser
            .frontend_version
            .as_deref()
            .is_some_and(|frontend| frontend.starts_with(&format!("tree-sitter-{language}-"))),
        "{path}: {parser:?}"
    );
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.source.span().file() == file.id && gap.detail == "unsupported-language"),
        "{path}"
    );
}

fn assert_definition(
    document: &NormalizedIrDocument,
    path: &str,
    bytes: &[u8],
    name: &str,
    kind: EntityKind,
    start: usize,
    end: usize,
) {
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    let matches: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().file() == file.id
                && site.source.span().start_byte() == u64::try_from(start).unwrap()
                && site.source.span().end_byte() == u64::try_from(end).unwrap()
        })
        .collect();
    assert_eq!(matches.len(), 1, "{path}: {name}");
    let site = matches[0];
    let entity = document
        .entities
        .iter()
        .find(|entity| site.target == OccurrenceTarget::Resolved { symbol: entity.id })
        .unwrap();
    assert_eq!(entity.canonical_name, name);
    assert_eq!(entity.kind, kind);
    assert_eq!(site.source.content_hash(), content_hash(bytes));
    assert_eq!(site.syntactic_text_hash, content_hash(&bytes[start..end]));
    assert!(document.relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Contains
            && relation.object == RelationEndpoint::Entity(entity.id)
    }));
}

fn assert_native_pair(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    python: &[u8],
    function: &str,
    lock: &[u8],
) -> NormalizedIrDocument {
    assert_source(
        service,
        receipt,
        "algorithm.py.DISABLED.txt",
        python,
        "python",
    );
    assert_source(service, receipt, "uv.lock", lock, "toml");
    let document = inspect(service, receipt);
    assert_native(&document, "algorithm.py.DISABLED.txt", "python");
    assert_native(&document, "uv.lock", "toml");
    assert_definition(
        &document,
        "algorithm.py.DISABLED.txt",
        python,
        function,
        EntityKind::Function,
        298,
        298 + function.len(),
    );
    assert_definition(
        &document,
        "uv.lock",
        lock,
        "\"version\"",
        EntityKind::Property,
        0,
        7,
    );
    document
}

#[test]
fn original_dormant_python_and_uv_lock_have_native_definitions_at_physical_spans() {
    let root = tempdir();
    let inputs: &[(&str, &[u8], &str)] = &[
        ("gaussian_naive_bayes.py.broken.txt", GAUSSIAN, "python"),
        ("disabled.py.DISABLED", GAUSSIAN, "python"),
        ("fuzzy_operations.py.DISABLED.txt", FUZZY, "python"),
        ("q_full_adder.py.DISABLED.txt", QUANTUM, "python"),
        ("gan.py_tf", GAN, "python"),
        ("uv.lock", UV_LOCK, "toml"),
    ];
    for (path, bytes, _) in inputs {
        fs::write(root.path().join(path), bytes).unwrap();
    }
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(root.path(), &corpus_index_deadline())
        .unwrap();
    let document = inspect(&service, &receipt);
    assert_eq!(document.files.len(), inputs.len());
    for (path, bytes, language) in inputs {
        assert_source(&service, &receipt, path, bytes, language);
        assert_native(&document, path, language);
    }
    for path in ["gaussian_naive_bayes.py.broken.txt", "disabled.py.DISABLED"] {
        assert_definition(
            &document,
            path,
            GAUSSIAN,
            "main",
            EntityKind::Function,
            298,
            302,
        );
    }
    assert_definition(
        &document,
        "fuzzy_operations.py.DISABLED.txt",
        FUZZY,
        "abc1",
        EntityKind::Variable,
        484,
        488,
    );
    assert_definition(
        &document,
        "q_full_adder.py.DISABLED.txt",
        QUANTUM,
        "quantum_full_adder",
        EntityKind::Function,
        320,
        338,
    );
    assert_definition(
        &document,
        "gan.py_tf",
        GAN,
        "ReLu",
        EntityKind::Function,
        208,
        212,
    );
    assert_definition(
        &document,
        "uv.lock",
        UV_LOCK,
        "\"version\"",
        EntityKind::Property,
        0,
        7,
    );
}

#[test]
fn python_looking_text_backups_and_conflicting_readers_do_not_gain_python_definitions() {
    let root = tempdir();
    let python = b"def mentioned():\n    return 1\n";
    for path in [
        "notes.txt",
        "backup.py.DISABLED.txt.bak",
        "backup.py_tf.bak",
    ] {
        fs::write(root.path().join(path), python).unwrap();
    }
    fs::write(
        root.path().join("anagrams.txt"),
        b"all_anagrams =\n{'abc': ['cab']}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("conflicting.py.DISABLED.txt"),
        b"#!/usr/bin/env bash\nprintf '%s' ready\n",
    )
    .unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service.index_repository(root.path(), &deadline()).unwrap();
    let document = inspect(&service, &receipt);
    assert_eq!(document.files.len(), 5);
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.language == "python" && entity.kind == EntityKind::Function)
    );
    let conflict = document
        .files
        .iter()
        .find(|file| file.path == "conflicting.py.DISABLED.txt")
        .unwrap();
    assert_eq!(conflict.language, "unknown");
    for file in &document.files {
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.source.span().file() == file.id
                    && gap.detail == "unsupported-language"),
            "{}",
            file.path
        );
    }
}

#[test]
fn explicit_configuration_precedes_dormant_python_and_uv_lock_filenames() {
    let root = tempdir();
    let storage = tempdir();
    let json = b"{\"configured\":1}\n";
    let python = b"def configured():\n    return 1\n";
    fs::write(root.path().join("assigned.py.DISABLED.txt"), json).unwrap();
    fs::write(root.path().join("uv.lock"), python).unwrap();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let configuration = "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'assigned.py.DISABLED.txt'='json'\n'uv.lock'='python'\n";
    let policy = FirstSliceStoragePolicy::resolve_user_config(Some(configuration), 2).unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    let receipt = service.index_repository(root.path(), &deadline()).unwrap();
    assert_source(&service, &receipt, "assigned.py.DISABLED.txt", json, "json");
    assert_source(&service, &receipt, "uv.lock", python, "python");
    let document = inspect(&service, &receipt);
    assert_native(&document, "assigned.py.DISABLED.txt", "json");
    assert_native(&document, "uv.lock", "python");
    assert_definition(
        &document,
        "uv.lock",
        python,
        "configured",
        EntityKind::Function,
        4,
        14,
    );
}

#[test]
fn python_dormant_and_uv_routes_survive_noop_incremental_reopen_and_restore() {
    let root = tempdir();
    let storage = tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(None, 2).unwrap();
    fs::write(root.path().join("algorithm.py.DISABLED.txt"), GAUSSIAN).unwrap();
    fs::write(root.path().join("uv.lock"), UV_LOCK).unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service
        .index_repository(root.path(), &corpus_index_deadline())
        .unwrap();
    assert_native_pair(&service, &first, GAUSSIAN, "main", UV_LOCK);
    assert_eq!(
        service
            .index_repository(root.path(), &corpus_index_deadline())
            .unwrap()
            .generation,
        first.generation
    );
    let changed_python =
        std::str::from_utf8(GAUSSIAN)
            .unwrap()
            .replacen("def main():", "def changed_main():", 1);
    let changed_lock =
        std::str::from_utf8(UV_LOCK)
            .unwrap()
            .replacen("version = 1", "version = 2", 1);
    assert_ne!(changed_python.as_bytes(), GAUSSIAN);
    assert_ne!(changed_lock.as_bytes(), UV_LOCK);
    fs::write(
        root.path().join("algorithm.py.DISABLED.txt"),
        &changed_python,
    )
    .unwrap();
    fs::write(root.path().join("uv.lock"), &changed_lock).unwrap();
    let updated = service
        .index_repository(root.path(), &corpus_index_deadline())
        .unwrap();
    assert_ne!(updated.generation, first.generation);
    let document = assert_native_pair(
        &service,
        &updated,
        changed_python.as_bytes(),
        "changed_main",
        changed_lock.as_bytes(),
    );
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "main")
    );
    drop(service);
    let mut service =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    assert_native_pair(&service, &first, GAUSSIAN, "main", UV_LOCK);
    assert_native_pair(
        &service,
        &updated,
        changed_python.as_bytes(),
        "changed_main",
        changed_lock.as_bytes(),
    );
    fs::write(root.path().join("algorithm.py.DISABLED.txt"), GAUSSIAN).unwrap();
    fs::write(root.path().join("uv.lock"), UV_LOCK).unwrap();
    let restored = service
        .index_repository(root.path(), &corpus_index_deadline())
        .unwrap();
    assert_eq!(restored.logical_snapshot, first.logical_snapshot);
    assert_native_pair(&service, &restored, GAUSSIAN, "main", UV_LOCK);
}
