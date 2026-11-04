//! Licensed original ActionScript sources retain native ownership and exact bytes.
//! Durable generations preserve declarations without certifying runtime calls.

use std::{
    fs,
    time::{Duration, Instant},
};

use rootlight_cancel::Cancellation;
use rootlight_ids::{SymbolId, content_hash};
use rootlight_ir::{
    EntityKind, NormalizedIrDocument, OccurrenceRole, OccurrenceTarget, RelationEndpoint,
    RelationPredicate,
};
use rootlight_runtime::RuntimePaths;
use rootlight_service::{FirstSliceIndexReceipt, FirstSliceService, FirstSliceStoragePolicy};

const ORIGINAL: &[u8] = include_bytes!(
    "../../../third_party/tree-sitter-actionscript-0.1.0/tests/fixtures/actionscript/IHook.as"
);

fn deadline() -> Cancellation {
    Cancellation::with_deadline(Instant::now().checked_add(Duration::from_secs(30)).unwrap())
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

fn definition(
    document: &NormalizedIrDocument,
    path: &str,
    source: &[u8],
    name: &str,
    kind: EntityKind,
    start: u64,
    end: u64,
) -> SymbolId {
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().file() == file.id
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    assert_eq!(sites.len(), 1, "{path}: {name}");
    let site = sites[0];
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("a written declaration must resolve to its entity")
    };
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.canonical_name, name);
    assert_eq!(entity.language, "actionscript");
    assert_eq!(site.source.content_hash(), content_hash(source));
    assert_eq!(
        site.syntactic_text_hash,
        content_hash(&source[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()])
    );
    assert_eq!(site.source.repository(), entity.repository);
    assert_eq!(site.source.generation(), entity.generation);
    assert_eq!(site.provenance, entity.provenance);
    symbol
}

fn assert_original(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    source: &[u8],
    method: &str,
) -> NormalizedIrDocument {
    let document = inspect(service, receipt);
    let file = document
        .files
        .iter()
        .find(|file| file.path == "IHook.as")
        .unwrap();
    assert_eq!(file.language, "actionscript");
    assert_eq!(file.byte_length, u64::try_from(source.len()).unwrap());
    assert_eq!(file.content_hash, content_hash(source));
    let native = document
        .provenance
        .iter()
        .find(|parser| parser.id == file.provenance)
        .unwrap();
    assert_eq!(native.language, "actionscript");
    assert_eq!(
        native.frontend_version.as_deref(),
        Some("tree-sitter-actionscript-0.1.0")
    );
    let reference = file.evidence.source.as_ref().unwrap();
    assert_eq!(reference.repository(), receipt.repository);
    assert_eq!(reference.generation(), receipt.generation);
    let read = service
        .source_read(receipt.generation, vec![reference.clone()], &deadline())
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].reference, *reference);
    assert_eq!(read.data.chunks[0].language, "actionscript");
    assert_eq!(read.data.chunks[0].bytes, source);
    let interface = definition(
        &document,
        "IHook.as",
        source,
        "IHook",
        EntityKind::Interface,
        660,
        665,
    );
    let end = 682 + u64::try_from(method.len()).unwrap();
    let method = definition(
        &document,
        "IHook.as",
        source,
        method,
        EntityKind::Method,
        682,
        end,
    );
    let contains: Vec<_> = document
        .relations
        .iter()
        .filter(|relation| {
            relation.predicate == RelationPredicate::Contains
                && relation.subject == RelationEndpoint::Entity(interface)
                && relation.object == RelationEndpoint::Entity(method)
        })
        .collect();
    assert_eq!(contains.len(), 1);
    let evidence = contains[0].evidence.source.as_ref().unwrap();
    assert_eq!(evidence.span().file(), file.id);
    assert_eq!(evidence.content_hash(), file.content_hash);
    assert!(evidence.span().start_byte() <= 682 && evidence.span().end_byte() >= end);
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.source.span().file() == file.id
            && matches!(
                gap.detail.as_str(),
                "unsupported-language" | "syntax-error-recovery"
            )
    }));
    document
}

#[test]
fn original_actionscript_interface_keeps_native_definitions_containment_and_exact_source() {
    assert_eq!(ORIGINAL.len(), 703);
    assert_eq!(&ORIGINAL[660..665], b"IHook");
    assert_eq!(&ORIGINAL[682..686], b"hook");
    let root = tempdir();
    fs::write(root.path().join("IHook.as"), ORIGINAL).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service.index_repository(root.path(), &deadline()).unwrap();
    let document = assert_original(&service, &receipt, ORIGINAL, "hook");
    assert!(
        !document
            .relations
            .iter()
            .any(|relation| relation.predicate == RelationPredicate::Calls)
    );
}

#[test]
fn actionscript_original_survives_noop_incremental_reopen_and_restoration() {
    let root = tempdir();
    let storage = tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(None, 2).unwrap();
    fs::write(root.path().join("IHook.as"), ORIGINAL).unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service.index_repository(root.path(), &deadline()).unwrap();
    assert_original(&service, &first, ORIGINAL, "hook");
    let noop = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, first.generation);
    let changed =
        std::str::from_utf8(ORIGINAL)
            .unwrap()
            .replacen("function hook()", "function invoke()", 1);
    assert_eq!(changed.len(), ORIGINAL.len() + 2);
    fs::write(root.path().join("IHook.as"), &changed).unwrap();
    let updated = service.index_repository(root.path(), &deadline()).unwrap();
    assert_ne!(updated.generation, first.generation);
    let document = assert_original(&service, &updated, changed.as_bytes(), "invoke");
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "hook")
    );
    drop(service);
    let mut service =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    assert_original(&service, &first, ORIGINAL, "hook");
    assert_original(&service, &updated, changed.as_bytes(), "invoke");
    fs::write(root.path().join("IHook.as"), ORIGINAL).unwrap();
    let restored = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(restored.logical_snapshot, first.logical_snapshot);
    assert_original(&service, &restored, ORIGINAL, "hook");
}

#[test]
fn actionscript_backups_text_and_explicit_configuration_keep_their_own_routes() {
    let root = tempdir();
    let storage = tempdir();
    fs::write(root.path().join("IHook.as.bak"), ORIGINAL).unwrap();
    fs::write(root.path().join("notes.txt"), ORIGINAL).unwrap();
    fs::write(root.path().join("assigned.as"), b"{\"configured\":1}\n").unwrap();
    fs::write(root.path().join("comments.as"), b"// interface Hidden { function ghost():void; }\nvar text:String = \"interface Fake {}\";\n").unwrap();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let config = "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'assigned.as'='json'\n";
    let policy = FirstSliceStoragePolicy::resolve_user_config(Some(config), 2).unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    let receipt = service.index_repository(root.path(), &deadline()).unwrap();
    let document = inspect(&service, &receipt);
    assert_eq!(document.files.len(), 4);
    assert!(!document.entities.iter().any(|entity| {
        entity.language == "actionscript"
            && matches!(
                entity.kind,
                EntityKind::Class
                    | EntityKind::Interface
                    | EntityKind::Function
                    | EntityKind::Method
                    | EntityKind::Constructor
            )
    }));
    for path in ["IHook.as.bak", "notes.txt"] {
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_ne!(file.language, "actionscript");
        let read = service
            .source_read(
                receipt.generation,
                vec![file.evidence.source.clone().unwrap()],
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks[0].bytes, ORIGINAL);
    }
    let configured = document
        .files
        .iter()
        .find(|file| file.path == "assigned.as")
        .unwrap();
    assert_eq!(configured.language, "json");
    let native = document
        .provenance
        .iter()
        .find(|parser| parser.id == configured.provenance)
        .unwrap();
    assert_eq!(native.language, "json");
    assert!(
        native
            .frontend_version
            .as_deref()
            .is_some_and(|version| version.starts_with("tree-sitter-json-"))
    );
}
