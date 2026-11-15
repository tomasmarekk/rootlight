//! Written spread operands survive durable native/project reconciliation.
//! Repeated source operations stay separate without copied Fields or overwrite claims.

use super::*;
use rootlight_ir::{
    FactDomain, FactEvidence, TYPESCRIPT_OBJECT_SPREAD_NAMESPACE, TypeScriptObjectSpreadProperties,
    decode_typescript_object_spread_envelope, new_typescript_object_spread_envelope,
};
use rootlight_query::{
    QueryBudget, TypeScriptObjectSpreadReadRequest, read_typescript_object_spread_page,
};
use rootlight_storage::{GenerationBudget, GenerationContext, GenerationReadLimit};
use std::collections::{BTreeMap, BTreeSet};

const PATH: &str = "spreads.ts";
const SOURCE: &str = concat!(
    "const first = sourceA, second = sourceB, value = 1;\n",
    "export const object = { before: value, ...first, ...second, ...first, after: value, ...select(value), ...null, ... /* source */ (second) };\n",
);
const MEMBER_GAP: &str = "typescript-object-member-structure-unavailable";

fn field_ids(document: &rootlight_ir::NormalizedIrDocument) -> BTreeMap<String, SymbolId> {
    document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Field
                && matches!(entity.canonical_name.as_str(), "before" | "after")
        })
        .map(|entity| (entity.canonical_name.clone(), entity.id))
        .collect()
}

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
    paths: &RuntimePaths,
    expected: usize,
) -> BTreeMap<String, SymbolId> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document.files.iter().find(|row| row.path == PATH).unwrap();
    assert_eq!(file.content_hash, content_hash(text.as_bytes()));
    let fields = field_ids(document);
    assert_eq!(fields.len(), 2);
    let mut warm = BTreeMap::new();
    let mut operands = Vec::new();
    let mut sites = BTreeSet::new();
    let mut reads = Vec::new();
    for envelope in document
        .extensions
        .iter()
        .filter(|row| row.namespace == TYPESCRIPT_OBJECT_SPREAD_NAMESPACE)
    {
        let spread = decode_typescript_object_spread_envelope(envelope).unwrap();
        assert_eq!(
            spread.properties,
            TypeScriptObjectSpreadProperties::Unexpanded
        );
        let full = envelope.evidence.source.as_ref().unwrap();
        let object = document
            .entities
            .iter()
            .find(|row| row.id == spread.object)
            .unwrap();
        assert_eq!(object.kind, EntityKind::Struct);
        assert_eq!(object.canonical_name, "<object-literal>");
        assert_eq!(object.provenance, envelope.provenance);
        let raw = &text[usize::try_from(full.span().start_byte()).unwrap()
            ..usize::try_from(full.span().end_byte()).unwrap()];
        assert!(raw.starts_with("..."));
        let operand = &text[usize::try_from(spread.operand.start_byte()).unwrap()
            ..usize::try_from(spread.operand.end_byte()).unwrap()];
        operands.push(operand.to_owned());
        assert!(sites.insert(full.span()));
        assert!(
            !document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == MEMBER_GAP && gap.source == *full)
        );
        assert!(!document.entities.iter().any(|entity| {
            entity.kind == EntityKind::Field
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span() == full.span())
        }));
        assert!(!document.occurrences.iter().any(
            |site| site.role == OccurrenceRole::Definition && site.source.span() == full.span()
        ));
        if matches!(operand, "first" | "second") {
            let references = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference && site.source.span() == spread.operand
                })
                .collect::<Vec<_>>();
            assert_eq!(references.len(), 1);
            assert_eq!(references[0].syntax_kind, "typescript.identifier.reference");
            assert_eq!(
                references[0].syntactic_text_hash,
                content_hash(operand.as_bytes())
            );
        }
        if operand == "select(value)" {
            assert!(
                document
                    .occurrences
                    .iter()
                    .any(|site| site.role == OccurrenceRole::CallSite
                        && site.source.span().start_byte() >= spread.operand.start_byte()
                        && site.source.span().end_byte() <= spread.operand.end_byte())
            );
        }
        let operand_source = SourceRef::new(
            receipt.repository,
            receipt.generation,
            spread.operand,
            file.content_hash,
            None,
        );
        reads.extend([full.clone(), operand_source]);
        assert!(warm.insert(envelope.id, (full.clone(), spread)).is_none());
    }
    assert_eq!(warm.len(), expected);
    if expected > 0 {
        operands.sort();
        assert_eq!(
            operands,
            [
                "(second)",
                "first",
                "first",
                "null",
                "second",
                "select(value)"
            ]
        );
    }
    if !reads.is_empty() {
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                reads.clone(),
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0)
                    .with_encoding(SourceEncoding::Bytes),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), reads.len());
        for (chunk, source) in read.data.chunks.iter().zip(&reads) {
            assert_eq!(&chunk.reference, source);
            assert_eq!(
                chunk.bytes,
                text.as_bytes()[usize::try_from(source.span().start_byte()).unwrap()
                    ..usize::try_from(source.span().end_byte()).unwrap()]
            );
        }
    }
    let cancellation = deadline();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    let directory = paths
        .state_dir()
        .join("first-slice/repositories")
        .join(receipt.repository.to_string())
        .join(receipt.generation.to_string());
    let reader = rootlight_catalog::OracleReader::open_in(&directory, &context).unwrap();
    let mut cold = BTreeMap::new();
    let mut after = None;
    loop {
        let request = TypeScriptObjectSpreadReadRequest::new(
            receipt.repository,
            receipt.generation,
            file.id,
            GenerationReadLimit::new(1).unwrap(),
        );
        let request = after.map_or(request, |cursor| request.with_after(cursor));
        let page =
            read_typescript_object_spread_page(&reader, request, &context, QueryBudget::default())
                .unwrap();
        for record in page.spreads() {
            assert!(
                cold.insert(record.id(), (record.source().clone(), *record.spread()))
                    .is_none()
            );
        }
        if page.range_complete() {
            assert_eq!(page.next_cursor(), None);
            break;
        }
        let next = page.next_cursor().unwrap();
        assert!(after.is_none_or(|cursor| next > cursor));
        after = Some(next);
    }
    assert_eq!(cold, warm);
    fields
}

fn open(
    policy: FirstSliceStoragePolicy,
    paths: &RuntimePaths,
    mode: FirstSliceIndexMode,
) -> FirstSliceService {
    let project = matches!(mode, FirstSliceIndexMode::Deep)
        .then(super::typescript_computed_methods::source_project);
    let (mut service, deferred) =
        FirstSliceService::open_durable_deferred_with_optional_project_analyzer(
            policy,
            paths.state_dir(),
            project,
        )
        .unwrap();
    service
        .install_complete_deferred_restore_progressively(&deferred, &deadline())
        .unwrap();
    service
}

fn durable(mode: FirstSliceIndexMode) {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(
        Some("version = \"1.3\"\n[storage]\nretained_generations = 4\n"),
        4,
    )
    .unwrap();
    let mut service = open(policy.clone(), &paths, mode);
    let structural = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let native_fields = field_ids(
        service
            .loaded_generation_snapshot(structural.generation)
            .unwrap()
            .document(),
    );
    let first = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert!(
        first
            .diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback"))
    );
    let fields = inspect(&service, &first, SOURCE, &paths, 6);
    assert_eq!(fields, native_fields);
    let noop = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(noop.generation, first.generation);
    let changed = format!("// λ😀\r\n{SOURCE}");
    fs::write(root.path().join(PATH), &changed).unwrap();
    let edited = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &edited, &changed, &paths, 6), fields);
    let removed = SOURCE
        .replace("...first, ...second, ...first, ", "")
        .replace(", ...select(value), ...null, ... /* source */ (second)", "");
    assert_ne!(removed, SOURCE);
    fs::write(root.path().join(PATH), &removed).unwrap();
    let removed_receipt = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(
        inspect(&service, &removed_receipt, &removed, &paths, 0),
        fields
    );
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let restored = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &restored, SOURCE, &paths, 6), fields);
    drop(service);
    let mut reopened = open(policy, &paths, mode);
    for (receipt, text, count) in [
        (&first, SOURCE, 6),
        (&edited, changed.as_str(), 6),
        (&removed_receipt, removed.as_str(), 0),
        (&restored, SOURCE, 6),
    ] {
        assert_eq!(inspect(&reopened, receipt, text, &paths, count), fields);
    }
    let noop = reopened
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(noop.generation, restored.generation);
}

#[test]
fn written_spreads_survive_native_edit_remove_restore_noop_and_cold_queries() {
    durable(FirstSliceIndexMode::Structural);
}

#[test]
fn repeated_spreads_preserve_native_fields_and_project_evaluation_through_storage() {
    durable(FirstSliceIndexMode::Deep);
}

fn native_document() -> rootlight_ir::NormalizedIrDocument {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let mut service =
        FirstSliceService::new_with_storage(2, MAX_RETAINED_SOURCE_BYTES, None, None).unwrap();
    let receipt = service.index_repository(root.path(), &deadline()).unwrap();
    service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap()
        .document()
        .clone()
}

fn gap_for(envelope: &rootlight_ir::ExtensionEnvelope) -> rootlight_ir::SkippedRegion {
    let full = envelope.evidence.source.clone().unwrap();
    let mut gap = rootlight_ir::SkippedRegion {
        id: FactId::from_bytes([0; 20]),
        repository: full.repository(),
        generation: full.generation(),
        source: full.clone(),
        domain: FactDomain::Entities,
        reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
        detail: MEMBER_GAP.into(),
        provenance: envelope.provenance,
        evidence: FactEvidence {
            source: Some(full),
            derivation: Vec::new(),
        },
    };
    gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
    gap
}

#[test]
fn reconciliation_restores_only_certified_spreads_and_preserves_missing_authority_gap() {
    let mut native = native_document();
    let position = native
        .extensions
        .iter()
        .position(|row| row.namespace == TYPESCRIPT_OBJECT_SPREAD_NAMESPACE)
        .unwrap();
    let missing = native.extensions.remove(position);
    native.skipped_regions.push(gap_for(&missing));
    let documents = [native.clone()];
    let shapes =
        crate::native_type_shapes::NativeTypeShapes::collect(&documents, &deadline()).unwrap();
    let mut project = native.clone();
    project
        .extensions
        .retain(|row| row.namespace != TYPESCRIPT_OBJECT_SPREAD_NAMESPACE);
    let restored = shapes
        .retain(project, &rootlight_ir::IrLimits::default(), &deadline())
        .unwrap();
    assert_eq!(
        restored
            .extensions
            .iter()
            .filter(|row| row.namespace == TYPESCRIPT_OBJECT_SPREAD_NAMESPACE)
            .count(),
        5
    );
    assert!(!restored.extensions.iter().any(|row| row.id == missing.id));
    assert!(restored.skipped_regions.contains(&gap_for(&missing)));
    assert_eq!(restored.entities, native.entities);
    assert_eq!(restored.occurrences, native.occurrences);
}

#[test]
fn stale_duplicate_foreign_or_gap_conflicting_spreads_cannot_gain_authority() {
    let native = native_document();
    let position = native
        .extensions
        .iter()
        .position(|row| row.namespace == TYPESCRIPT_OBJECT_SPREAD_NAMESPACE)
        .unwrap();
    for mutation in 0..5 {
        let mut document = native.clone();
        let envelope = document.extensions[position].clone();
        match mutation {
            0 => document.extensions[position].payload.push(' '),
            1 => document.extensions.push(envelope.clone()),
            2 => {
                let mut spread = decode_typescript_object_spread_envelope(&envelope).unwrap();
                spread.object = SymbolId::from_bytes([9; 20]);
                document.extensions[position] = new_typescript_object_spread_envelope(
                    document.repository,
                    document.generation,
                    envelope.provenance,
                    envelope.evidence.source.clone().unwrap(),
                    &spread,
                )
                .unwrap();
            }
            3 => {
                let spread = decode_typescript_object_spread_envelope(&envelope).unwrap();
                let source = envelope.evidence.source.as_ref().unwrap();
                let stale = SourceRef::new(
                    source.repository(),
                    source.generation(),
                    source.span(),
                    content_hash(b"stale spread"),
                    None,
                );
                document.extensions[position] = new_typescript_object_spread_envelope(
                    document.repository,
                    document.generation,
                    envelope.provenance,
                    stale,
                    &spread,
                )
                .unwrap();
            }
            4 => document.skipped_regions.push(gap_for(&envelope)),
            _ => unreachable!(),
        }
        assert!(
            crate::native_type_shapes::NativeTypeShapes::collect(&[document], &deadline()).is_err(),
            "mutation {mutation}"
        );
    }
    let documents = [native.clone()];
    let shapes =
        crate::native_type_shapes::NativeTypeShapes::collect(&documents, &deadline()).unwrap();
    let mut conflicting = native.clone();
    conflicting.extensions[position].payload.push(' ');
    assert!(
        shapes
            .retain(conflicting, &rootlight_ir::IrLimits::default(), &deadline())
            .is_err()
    );
    let mut stale = native.clone();
    stale.files[0].content_hash = content_hash(b"stale file");
    assert!(
        shapes
            .retain(stale, &rootlight_ir::IrLimits::default(), &deadline())
            .is_err()
    );
    let mut project = native;
    project
        .extensions
        .retain(|row| row.namespace != TYPESCRIPT_OBJECT_SPREAD_NAMESPACE);
    let mut limits = rootlight_ir::IrLimits::default();
    limits.max_extensions = project.extensions.len();
    assert!(shapes.retain(project, &limits, &deadline()).is_err());
}
