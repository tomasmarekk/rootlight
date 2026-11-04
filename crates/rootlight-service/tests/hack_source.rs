//! Licensed original Hack sources retain native ownership and physical bytes.
//! Durable generations preserve written identities without promoting Calls.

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

const NODE: &[u8] =
    include_bytes!("../../../third_party/tree-sitter-hack-0.0.4/tests/fixtures/hack/Node.hack");
const CODEGEN: &[u8] = include_bytes!(
    "../../../third_party/tree-sitter-hack-0.0.4/tests/fixtures/hack-codegen/DormField.php"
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

fn offset(source: &[u8], prefix: &[u8], skip: usize) -> u64 {
    u64::try_from(
        source
            .windows(prefix.len())
            .position(|part| part == prefix)
            .unwrap()
            + skip,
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
) -> SymbolId {
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    let end = start + u64::try_from(name.len()).unwrap();
    assert_eq!(
        &source[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()],
        name.as_bytes()
    );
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
        panic!("a written Hack declaration resolves to its entity")
    };
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.canonical_name, name);
    assert_eq!(entity.language, "hack");
    assert_eq!(site.source.content_hash(), content_hash(source));
    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
    assert_eq!(site.source.repository(), entity.repository);
    assert_eq!(site.source.generation(), entity.generation);
    assert_eq!(site.provenance, entity.provenance);
    symbol
}

fn contains(
    document: &NormalizedIrDocument,
    parent: SymbolId,
    child: SymbolId,
    source: &[u8],
    start: u64,
    end: u64,
) {
    let edges: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(parent)
                && edge.object == RelationEndpoint::Entity(child)
        })
        .collect();
    assert_eq!(edges.len(), 1);
    let reference = edges[0].evidence.source.as_ref().unwrap();
    assert_eq!(reference.content_hash(), content_hash(source));
    assert!(reference.span().start_byte() <= start && reference.span().end_byte() >= end);
}

fn assert_source(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    document: &NormalizedIrDocument,
    path: &str,
    source: &[u8],
) {
    let file = document
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap();
    assert_eq!(file.language, "hack");
    assert_eq!(file.byte_length, u64::try_from(source.len()).unwrap());
    assert_eq!(file.content_hash, content_hash(source));
    let parser = document
        .provenance
        .iter()
        .find(|parser| parser.id == file.provenance)
        .unwrap();
    assert_eq!(parser.language, "hack");
    assert_eq!(
        parser.frontend_version.as_deref(),
        Some("tree-sitter-hack-0.0.4")
    );
    let reference = file.evidence.source.as_ref().unwrap();
    assert_eq!(reference.repository(), receipt.repository);
    assert_eq!(reference.generation(), receipt.generation);
    let read = service
        .source_read(receipt.generation, vec![reference.clone()], &deadline())
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].reference, *reference);
    assert_eq!(read.data.chunks[0].language, "hack");
    assert_eq!(read.data.chunks[0].bytes, source);
}

fn assert_node(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    source: &[u8],
    method: &str,
) -> NormalizedIrDocument {
    let document = inspect(service, receipt);
    assert_source(service, receipt, &document, "Node.hack", source);
    let namespace = definition(
        &document,
        "Node.hack",
        source,
        "Facebook\\XHP\\Core",
        EntityKind::Namespace,
        offset(source, b"namespace Facebook\\XHP\\Core;", 10),
    );
    let class = definition(
        &document,
        "Node.hack",
        source,
        "node",
        EntityKind::Class,
        595,
    );
    let member = definition(
        &document,
        "Node.hack",
        source,
        method,
        EntityKind::Method,
        3250,
    );
    contains(&document, namespace, class, source, 595, 599);
    contains(
        &document,
        class,
        member,
        source,
        3250,
        3250 + u64::try_from(method.len()).unwrap(),
    );
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.language == "hack" && entity.kind == EntityKind::Parameter)
    );
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
    document
}

#[test]
fn original_hack_and_php_named_hack_keep_native_owners_and_exact_source() {
    assert_eq!(NODE.len(), 26_406);
    assert_eq!(CODEGEN.len(), 1_265);
    assert_eq!(&NODE[595..599], b"node");
    assert_eq!(&NODE[3250..3261], b"appendChild");
    let root = tempdir();
    fs::write(root.path().join("Node.hack"), NODE).unwrap();
    fs::write(root.path().join("DormField.php"), CODEGEN).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service.index_repository(root.path(), &deadline()).unwrap();
    let document = assert_node(&service, &receipt, NODE, "appendChild");
    assert_source(&service, &receipt, &document, "DormField.php", CODEGEN);
    let namespace = definition(
        &document,
        "DormField.php",
        CODEGEN,
        "Facebook\\HackCodegen",
        EntityKind::Namespace,
        offset(CODEGEN, b"namespace Facebook\\HackCodegen;", 10),
    );
    let class_start = offset(CODEGEN, b"class DormField", 6);
    let class = definition(
        &document,
        "DormField.php",
        CODEGEN,
        "DormField",
        EntityKind::Class,
        class_start,
    );
    contains(
        &document,
        namespace,
        class,
        CODEGEN,
        class_start,
        class_start + 9,
    );
    for (name, kind, prefix) in [
        (
            "__construct",
            EntityKind::Constructor,
            b"function __construct".as_slice(),
        ),
        (
            "getDbColumn",
            EntityKind::Method,
            b"function getDbColumn".as_slice(),
        ),
    ] {
        let start = offset(CODEGEN, prefix, 9);
        let member = definition(&document, "DormField.php", CODEGEN, name, kind, start);
        contains(
            &document,
            class,
            member,
            CODEGEN,
            start,
            start + u64::try_from(name.len()).unwrap(),
        );
    }
}

#[test]
fn original_hack_survives_noop_incremental_reopen_and_restoration() {
    let root = tempdir();
    let storage = tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(None, 2).unwrap();
    fs::write(root.path().join("Node.hack"), NODE).unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service.index_repository(root.path(), &deadline()).unwrap();
    assert_node(&service, &first, NODE, "appendChild");
    let noop = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, first.generation);
    let changed = std::str::from_utf8(NODE).unwrap().replacen(
        "function appendChild(",
        "function attachChild(",
        1,
    );
    assert_ne!(changed.as_bytes(), NODE);
    assert_eq!(changed.len(), NODE.len());
    fs::write(root.path().join("Node.hack"), &changed).unwrap();
    let updated = service.index_repository(root.path(), &deadline()).unwrap();
    assert_ne!(updated.generation, first.generation);
    let document = assert_node(&service, &updated, changed.as_bytes(), "attachChild");
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Method
                && entity.canonical_name == "appendChild")
    );
    drop(service);
    let mut service =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    assert_node(&service, &first, NODE, "appendChild");
    assert_node(&service, &updated, changed.as_bytes(), "attachChild");
    fs::write(root.path().join("Node.hack"), NODE).unwrap();
    let restored = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(restored.logical_snapshot, first.logical_snapshot);
    assert_node(&service, &restored, NODE, "appendChild");
}

#[test]
fn hack_backups_php_defaults_foreign_readers_and_configuration_keep_their_routes() {
    let root = tempdir();
    let storage = tempdir();
    fs::write(root.path().join("DormField.php.bak"), CODEGEN).unwrap();
    fs::write(root.path().join("notes.txt"), CODEGEN).unwrap();
    fs::write(root.path().join("header.hh"), CODEGEN).unwrap();
    fs::write(
        root.path().join("ordinary.php"),
        b"<?php\nfunction ordinary() {}\n",
    )
    .unwrap();
    fs::write(root.path().join("assigned.hack"), b"{\"configured\":1}\n").unwrap();
    fs::write(
        root.path().join("foreign.hack"),
        b"#!/usr/bin/env python\ndef foreign():\n    pass\n",
    )
    .unwrap();
    fs::write(
        root.path().join("comments.hack"),
        b"// class Ghost { function phantom(): void; }\n",
    )
    .unwrap();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let config = "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'assigned.hack'='json'\n";
    let policy = FirstSliceStoragePolicy::resolve_user_config(Some(config), 2).unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    let receipt = service.index_repository(root.path(), &deadline()).unwrap();
    let document = inspect(&service, &receipt);
    assert_eq!(document.files.len(), 7);
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.language == "hack"
                && matches!(
                    entity.kind,
                    EntityKind::Class
                        | EntityKind::Interface
                        | EntityKind::Function
                        | EntityKind::Method
                        | EntityKind::Constructor
                ))
    );
    for path in [
        "DormField.php.bak",
        "notes.txt",
        "header.hh",
        "foreign.hack",
    ] {
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_ne!(file.language, "hack", "{path}");
    }
    let ordinary = document
        .files
        .iter()
        .find(|file| file.path == "ordinary.php")
        .unwrap();
    assert_eq!(ordinary.language, "php");
    let configured = document
        .files
        .iter()
        .find(|file| file.path == "assigned.hack")
        .unwrap();
    assert_eq!(configured.language, "json");
    let parser = document
        .provenance
        .iter()
        .find(|parser| parser.id == configured.provenance)
        .unwrap();
    assert_eq!(parser.language, "json");
    assert!(
        parser
            .frontend_version
            .as_deref()
            .is_some_and(|version| version.starts_with("tree-sitter-json-"))
    );
}
