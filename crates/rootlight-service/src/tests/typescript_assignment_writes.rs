//! Flat assignment targets preserve real declarations across native/project refinement.
//! Writes remain distinct from same-span References and never create pattern Fields.

use super::*;
use rootlight_ir::{
    EvidenceKind, FactDomain, FactEvidence, FactRef, ProducerKind, RelationEndpoint,
    SYMBOL_IDENTITY_CLAIM_NAMESPACE,
};
use std::collections::{BTreeMap, BTreeSet};

const PATH: &str = "assignments.ts";
const ASSIGNMENT: &str = ";({ promise, cb } = createPromiseCallback())";
const SOURCE: &str = concat!(
    "export function makeRenderer() {\n",
    "  return {\n",
    "    renderToString: (context?: any, cb?: any) => {\n",
    "      let promise;\n",
    "      if (!cb) { ;({ promise, cb } = createPromiseCallback()) }\n",
    "      return promise;\n",
    "    },\n",
    "    render(component: any, context?: any, cb?: any) {\n",
    "      let promise;\n",
    "      if (!cb) { ;({ promise, cb } = createPromiseCallback()) }\n",
    "      return promise;\n",
    "    }\n",
    "  };\n",
    "}\n",
);
const WRITE: &str = "typescript.destructuring_assignment.write";
const GAP: &str = "typescript-destructuring-assignment-write-unavailable";

fn identities(
    document: &rootlight_ir::NormalizedIrDocument,
) -> BTreeMap<(EntityKind, String), Vec<SymbolId>> {
    let mut result = BTreeMap::<_, Vec<_>>::new();
    for entity in &document.entities {
        if matches!(
            entity.kind,
            EntityKind::Variable | EntityKind::Parameter | EntityKind::Field | EntityKind::Method
        ) {
            result
                .entry((entity.kind, entity.canonical_name.clone()))
                .or_default()
                .push(entity.id);
        }
    }
    for values in result.values_mut() {
        values.sort();
    }
    result
}

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
    expected: usize,
    mode: FirstSliceIndexMode,
) -> BTreeMap<(EntityKind, String), Vec<SymbolId>> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let writes = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == WRITE)
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), expected);
    let mut reads = Vec::new();
    for write in writes {
        assert_eq!(write.role, OccurrenceRole::Write);
        assert_eq!(write.confidence.get(), 900);
        let name = &text[usize::try_from(write.source.span().start_byte()).unwrap()
            ..usize::try_from(write.source.span().end_byte()).unwrap()];
        assert!(matches!(name, "promise" | "cb"));
        let OccurrenceTarget::Resolved { symbol } = write.target else {
            panic!("existing target")
        };
        let target = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(target.canonical_name, name);
        assert_eq!(
            target.kind,
            if name == "promise" {
                EntityKind::Variable
            } else {
                EntityKind::Parameter
            }
        );
        let producer = document
            .provenance
            .iter()
            .find(|row| row.id == write.provenance)
            .unwrap();
        assert_eq!(producer.producer_kind, ProducerKind::Parser);
        assert_eq!(producer.tier, AnalysisTier::TierD);
        let full = write.evidence.source.as_ref().unwrap();
        assert_eq!(
            &text[usize::try_from(full.span().start_byte()).unwrap()
                ..usize::try_from(full.span().end_byte()).unwrap()],
            "{ promise, cb } = createPromiseCallback()"
        );
        assert_eq!(write.evidence.derivation, [FactRef::Entity(symbol)]);
        assert!(
            !document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == GAP && gap.source == *full)
        );
        let definitions = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol })
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition
                    && site.source == definitions[0].source)
                .count(),
            1
        );
        assert!(definitions[0].source.span().end_byte() < full.span().start_byte());
        assert_eq!(
            &text[usize::try_from(definitions[0].source.span().start_byte()).unwrap()
                ..usize::try_from(definitions[0].source.span().end_byte()).unwrap()],
            name
        );
        assert!(
            !document
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Definition
                    && site.source.span() == write.source.span())
        );
        let references = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.source == write.source)
            .collect::<Vec<_>>();
        assert_eq!(references.len(), 1);
        let reference = references[0];
        assert_eq!(reference.target, write.target);
        assert_eq!(reference.enclosing, write.enclosing);
        assert_eq!(reference.syntax_kind, "typescript.identifier.reference");
        assert_eq!(reference.syntactic_text_hash, write.syntactic_text_hash);
        let references_to = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(reference.id)
                    && edge.predicate == RelationPredicate::RefersTo
            })
            .collect::<Vec<_>>();
        assert_eq!(references_to.len(), 1);
        assert_eq!(references_to[0].object, RelationEndpoint::Entity(symbol));
        let writes_to = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(write.id)
                    && edge.predicate == RelationPredicate::Writes
            })
            .collect::<Vec<_>>();
        assert_eq!(writes_to.len(), 1);
        let edge = writes_to[0];
        assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
        assert_eq!(edge.evidence.source.as_ref(), Some(full));
        assert_eq!(edge.evidence.derivation, [FactRef::Entity(symbol)]);
        assert_eq!(edge.evidence_kind, EvidenceKind::Derived);
        let owner = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == write.enclosing)
            .unwrap();
        let owner_source = owner.evidence.source.as_ref().unwrap();
        assert_eq!(owner_source.content_hash(), full.content_hash());
        assert_eq!(owner_source.span().file(), full.span().file());
        assert!(
            owner_source.span().start_byte() <= full.span().start_byte()
                && full.span().end_byte() <= owner_source.span().end_byte()
        );
        if matches!(mode, FirstSliceIndexMode::Structural) {
            let arrow = write.source.span().start_byte()
                < u64::try_from(text.find("render(component").unwrap()).unwrap();
            assert_eq!(
                owner.canonical_name,
                if arrow { "makeRenderer" } else { "render" }
            );
            assert_eq!(
                owner.kind,
                if arrow {
                    EntityKind::Function
                } else {
                    EntityKind::Method
                }
            );
        } else {
            assert_eq!(reference.confidence.get(), 850);
            let producer = document
                .provenance
                .iter()
                .find(|row| row.id == reference.provenance)
                .unwrap();
            assert_eq!(producer.producer_kind, ProducerKind::Derivation);
            assert_eq!(producer.tier, AnalysisTier::TierB);
            assert_eq!(definitions[0].enclosing, Some(target.id));
            assert_eq!(target.tier, AnalysisTier::TierB);
        }
        assert!(
            document
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() >= full.span().start_byte()
                    && site.source.span().end_byte() <= full.span().end_byte())
        );
        reads.extend([
            write.source.clone(),
            full.clone(),
            definitions[0].source.clone(),
        ]);
    }
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field
                && matches!(entity.canonical_name.as_str(), "promise" | "cb"))
    );
    if !reads.is_empty() {
        let result = service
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
        assert!(result.data.execution.is_complete());
        assert_eq!(result.data.chunks.len(), reads.len());
        for (chunk, source) in result.data.chunks.iter().zip(&reads) {
            assert_eq!(&chunk.reference, source);
            assert_eq!(
                chunk.bytes,
                text.as_bytes()[usize::try_from(source.span().start_byte()).unwrap()
                    ..usize::try_from(source.span().end_byte()).unwrap()]
            );
        }
    }
    identities(document)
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
    let first = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert!(
        first
            .diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback")),
        "unexpected project fallback: {:?}",
        first.diagnostics
    );
    let ids = inspect(&service, &first, SOURCE, 4, mode);
    let noop = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(noop.generation, first.generation);
    let changed = format!("// λ😀\r\n{SOURCE}");
    fs::write(root.path().join(PATH), &changed).unwrap();
    let edited = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &edited, &changed, 4, mode), ids);
    let removed = SOURCE.replace(ASSIGNMENT, "");
    fs::write(root.path().join(PATH), &removed).unwrap();
    let removed_receipt = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &removed_receipt, &removed, 0, mode), ids);
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let restored = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &restored, SOURCE, 4, mode), ids);
    drop(service);
    let mut reopened = open(policy, &paths, mode);
    for (receipt, text, count) in [
        (&first, SOURCE, 4),
        (&edited, changed.as_str(), 4),
        (&removed_receipt, removed.as_str(), 0),
        (&restored, SOURCE, 4),
    ] {
        assert_eq!(inspect(&reopened, receipt, text, count, mode), ids);
    }
    let noop = reopened
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(noop.generation, restored.generation);
}

#[test]
fn assignment_writes_keep_native_declarations_through_edits_and_durable_reopen() {
    durable(FirstSliceIndexMode::Structural);
}

#[test]
fn assignment_writes_keep_project_declaration_conventions_without_losing_exact_targets() {
    durable(FirstSliceIndexMode::Deep);
}

fn native() -> rootlight_ir::NormalizedIrDocument {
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

fn candidate_project(
    native: &rootlight_ir::NormalizedIrDocument,
) -> rootlight_ir::NormalizedIrDocument {
    let writes = native
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == WRITE)
        .map(|site| site.source.span())
        .collect::<BTreeSet<_>>();
    assert_eq!(writes.len(), 4);
    let mut project = native.clone();
    let mut remap = BTreeMap::new();
    project
        .occurrences
        .retain(|site| site.role != OccurrenceRole::Write);
    project
        .relations
        .retain(|edge| edge.predicate != RelationPredicate::Writes);
    for reference in &mut project.occurrences {
        if reference.role == OccurrenceRole::Reference && writes.contains(&reference.source.span())
        {
            let OccurrenceTarget::Resolved { symbol } = reference.target else {
                panic!("native exact target")
            };
            let old = reference.id;
            reference.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: rootlight_ir::CoverageStatus::Complete,
            };
            reference.confidence = rootlight_ir::Confidence::new(399).unwrap();
            reference.id = rootlight_ir::derive_occurrence_record_id(reference).unwrap();
            remap.insert(old, reference.id);
        }
    }
    for edge in &mut project.relations {
        if let RelationEndpoint::Occurrence(old) = edge.subject
            && let Some(new) = remap.get(&old)
        {
            edge.subject = RelationEndpoint::Occurrence(*new);
            edge.confidence = rootlight_ir::Confidence::new(399).unwrap();
            edge.id = rootlight_ir::derive_relation_record_id(edge).unwrap();
        }
    }
    project
}

#[test]
fn only_complete_native_write_pairs_recover_project_candidates() {
    let native = native();
    let project = candidate_project(&native);
    let refined = crate::refinement::retain_structural_occurrences(
        project.clone(),
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    for write in native
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == WRITE)
    {
        let references = refined
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.source == write.source)
            .collect::<Vec<_>>();
        assert_eq!(references.len(), 1);
        assert_eq!(references[0].target, write.target);
        assert_eq!(references[0].confidence.get(), 900);
        assert!(refined.occurrences.contains(write));
    }
    let mut missing = native.clone();
    missing.occurrences.retain(|site| site.syntax_kind != WRITE);
    missing
        .relations
        .retain(|edge| edge.predicate != RelationPredicate::Writes);
    let unchanged = crate::refinement::retain_structural_occurrences(
        project,
        &[missing],
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    assert!(
        unchanged
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference
                && native
                    .occurrences
                    .iter()
                    .any(|write| write.syntax_kind == WRITE && write.source == site.source))
            .all(|site| matches!(site.target, OccurrenceTarget::Candidates { .. }))
    );
}

#[test]
fn corrupted_source_bindings_conflicts_limits_and_cancellation_refuse_recovery() {
    let native = native();
    let project = candidate_project(&native);
    let write = native
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == WRITE)
        .unwrap();
    for mutation in 0..5 {
        let mut changed = native.clone();
        match mutation {
            0 => changed.relations.retain(|edge| {
                !(edge.subject == RelationEndpoint::Occurrence(write.id)
                    && edge.predicate == RelationPredicate::Writes)
            }),
            1 => {
                let row = changed
                    .occurrences
                    .iter_mut()
                    .find(|site| site.id == write.id)
                    .unwrap();
                row.confidence = rootlight_ir::Confidence::new(399).unwrap();
                row.id = rootlight_ir::derive_occurrence_record_id(row).unwrap();
            }
            2 => {
                let row = changed
                    .occurrences
                    .iter_mut()
                    .find(|site| site.id == write.id)
                    .unwrap();
                let full = row.evidence.source.as_ref().unwrap();
                row.evidence.source = Some(SourceRef::new(
                    full.repository(),
                    full.generation(),
                    full.span(),
                    content_hash(b"stale"),
                    None,
                ));
                row.id = rootlight_ir::derive_occurrence_record_id(row).unwrap();
            }
            3 => {
                changed.extensions.retain(|row| {
                    !(row.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                        && row.evidence.derivation == write.evidence.derivation)
                });
            }
            4 => {
                let full = write.evidence.source.clone().unwrap();
                let mut gap = rootlight_ir::SkippedRegion {
                    id: FactId::from_bytes([0; 20]),
                    repository: native.repository,
                    generation: native.generation,
                    source: full.clone(),
                    domain: FactDomain::Relations,
                    reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
                    detail: GAP.into(),
                    provenance: write.provenance,
                    evidence: FactEvidence {
                        source: Some(full),
                        derivation: Vec::new(),
                    },
                };
                gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
                changed.skipped_regions.push(gap);
            }
            _ => unreachable!(),
        }
        assert!(
            crate::refinement::retain_structural_occurrences(
                project.clone(),
                &[changed],
                &rootlight_ir::IrLimits::default(),
                &deadline()
            )
            .is_err(),
            "mutation {mutation}"
        );
    }
    let mut conflict = project.clone();
    let other = conflict
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function)
        .unwrap()
        .id;
    let reference = conflict
        .occurrences
        .iter_mut()
        .find(|site| site.role == OccurrenceRole::Reference && site.source == write.source)
        .unwrap();
    reference.target = OccurrenceTarget::Resolved { symbol: other };
    reference.id = rootlight_ir::derive_occurrence_record_id(reference).unwrap();
    assert!(
        crate::refinement::retain_structural_occurrences(
            conflict,
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline()
        )
        .is_err()
    );
    for resource in 0..3 {
        let mut limits = rootlight_ir::IrLimits::default();
        match resource {
            0 => limits.max_occurrences = project.occurrences.len(),
            1 => limits.max_relations = project.relations.len(),
            2 => limits.max_total_records = crate::normalized_record_count(&project).unwrap(),
            _ => unreachable!(),
        }
        assert!(
            crate::refinement::retain_structural_occurrences(
                project.clone(),
                std::slice::from_ref(&native),
                &limits,
                &deadline()
            )
            .is_err()
        );
    }
    let cancellation = Cancellation::new();
    cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(
        crate::refinement::retain_structural_occurrences(
            project,
            &[native],
            &rootlight_ir::IrLimits::default(),
            &cancellation
        )
        .is_err()
    );
}

#[test]
fn sibling_arrow_and_inner_block_shadow_targets_keep_physical_declarations() {
    let text = "export function suite() { return { first: (cb?: any) => { let promise; ({ promise, cb } = createPromiseCallback()); }, second: (cb?: any) => { let promise; { let cb; ({ promise, cb } = createPromiseCallback()); } } }; }";
    for mode in [FirstSliceIndexMode::Structural, FirstSliceIndexMode::Deep] {
        let root = durable_test_tempdir();
        fs::write(root.path().join(PATH), text).unwrap();
        let mut service = FirstSliceService::new_with_storage(
            2,
            MAX_RETAINED_SOURCE_BYTES,
            None,
            matches!(mode, FirstSliceIndexMode::Deep)
                .then(super::typescript_computed_methods::source_project),
        )
        .unwrap();
        let receipt = service
            .index_repository_with_mode(root.path(), mode, &deadline())
            .unwrap();
        assert!(
            receipt
                .diagnostics
                .iter()
                .all(|row| !row.code.ends_with("-fallback")),
            "unexpected project fallback: {:?}",
            receipt.diagnostics
        );
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let writes = document
            .occurrences
            .iter()
            .filter(|site| site.syntax_kind == WRITE)
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 4);
        let split = u64::try_from(text.find("second:").unwrap()).unwrap();
        for write in writes {
            let OccurrenceTarget::Resolved { symbol } = write.target else {
                panic!("exact target")
            };
            let definition = document
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.target == (OccurrenceTarget::Resolved { symbol })
                })
                .unwrap();
            assert_eq!(
                definition.source.span().start_byte() > split,
                write.source.span().start_byte() > split
            );
            if write.syntactic_text_hash == content_hash(b"cb")
                && write.source.span().start_byte() > split
            {
                let target = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(target.kind, EntityKind::Variable);
                assert_eq!(
                    definition.source.span().start_byte(),
                    u64::try_from(text.find("let cb").unwrap() + 4).unwrap()
                );
            }
        }
    }
}

#[test]
fn unsupported_assignment_shapes_keep_their_full_relation_gap_in_deep_output() {
    let text = "export function make(cb?: any) { let promise; ({ promise: renamed, cb } = createPromiseCallback()); return promise; }";
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), text).unwrap();
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(super::typescript_computed_methods::source_project()),
    )
    .unwrap();
    let structural = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let first = service
        .loaded_generation_snapshot(structural.generation)
        .unwrap();
    let gaps = first
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == GAP)
        .map(|gap| gap.source.span())
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1);
    let deep = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    let current = service.loaded_generation_snapshot(deep.generation).unwrap();
    assert!(
        current
            .document()
            .occurrences
            .iter()
            .all(|site| site.syntax_kind != WRITE)
    );
    assert_eq!(
        current
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == GAP)
            .map(|gap| gap.source.span())
            .collect::<Vec<_>>(),
        gaps
    );
}
