//! Public computed-member bundles retain source structure and an explicit key gap.
//! Durable reads preserve native lexical certainty through edits and reopening.

use super::*;
use rootlight_ir::{ContainerRef, RelationEndpoint};
use std::collections::BTreeMap;

const PATH: &str = "computed.ts";
const SOURCE: &str = "const key='x', value=1;\nconst keyRead=key, ordinary=value;\nexport const object={ [key]: value };\n";

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
    project: bool,
) -> BTreeMap<String, SymbolId> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == PATH)
        .unwrap();
    assert_eq!(file.content_hash, content_hash(text.as_bytes()));
    let at = |start: usize, end: usize| {
        SourceRef::new(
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
        )
    };
    let start = text.find("[key]").unwrap();
    let full = at(start, start + "[key]: value".len());
    let name = at(start, start + 5);
    let fields = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Field)
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), 1);
    let field = fields[0];
    assert_eq!(field.canonical_name, "<computed-property>");
    assert_eq!(field.display_name, "[key]");
    assert_eq!(field.flags, [rootlight_ir::EntityFlag::Synthetic]);
    assert_eq!(field.evidence.source.as_ref(), Some(&full));
    let Some(ContainerRef::Entity(owner)) = field.container else {
        panic!("computed member retains native object ownership")
    };
    let shape = document
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(shape.kind, EntityKind::Struct);
    assert_eq!(shape.canonical_name, "<object-literal>");
    assert_eq!(shape.flags, [rootlight_ir::EntityFlag::Synthetic]);
    assert_eq!(shape.container, Some(ContainerRef::File(file.id)));
    for (entity, label, definition_span, parent) in [
        (
            field,
            "typescript.source_object_computed_field.definition",
            name.clone(),
            RelationEndpoint::Entity(owner),
        ),
        (
            shape,
            "typescript.source_object_shape.definition",
            shape.evidence.source.clone().unwrap(),
            RelationEndpoint::File(file.id),
        ),
    ] {
        let explained = service
            .symbol_explain(receipt.generation, entity.id, &deadline())
            .unwrap();
        assert!(explained.data.execution.is_complete());
        assert_eq!(&explained.data.entity, entity);
        let definitions = explained
            .data
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == OccurrenceTarget::Resolved { symbol: entity.id }
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].syntax_kind, label);
        assert_eq!(definitions[0].source, definition_span);
        assert_eq!(
            definitions[0].enclosing,
            if entity.id == field.id {
                Some(owner)
            } else {
                None
            }
        );
        assert_eq!(definitions[0].evidence.source, entity.evidence.source);
        assert_eq!(
            explained
                .data
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == parent
                    && edge.object == RelationEndpoint::Entity(entity.id)
                    && edge.evidence.source == entity.evidence.source)
                .count(),
            1
        );
    }
    let gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.domain == rootlight_ir::FactDomain::Relations
                && gap.detail == "typescript-computed-key-identity-unavailable"
                && gap.source == full
        })
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].provenance, field.provenance);
    assert_eq!(gaps[0].evidence.source.as_ref(), Some(&full));
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == rootlight_ir::FactDomain::Entities && gap.source == full)
    );
    let mut identities =
        BTreeMap::from([("shape".to_owned(), owner), ("field".to_owned(), field.id)]);
    for (spelling, baseline, read_start, initializer_owner) in [
        ("key", "keyRead=key", start + 1, "keyRead"),
        ("value", "ordinary=value", start + 7, "ordinary"),
    ] {
        let variable = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == spelling)
            .unwrap();
        let baseline_start = text.find(baseline).unwrap() + baseline.find('=').unwrap() + 1;
        let mut reads = Vec::new();
        for position in [read_start, baseline_start] {
            let source = at(position, position + spelling.len());
            let sites = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference && site.source == source)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            let expected = if project {
                OccurrenceTarget::Resolved {
                    symbol: variable.id,
                }
            } else {
                OccurrenceTarget::Candidates {
                    symbols: vec![variable.id],
                    total_count: 1,
                    completeness: rootlight_ir::CoverageStatus::Complete,
                }
            };
            assert_eq!(sites[0].target, expected);
            reads.push(sites[0]);
        }
        assert_eq!(reads[0].target, reads[1].target);
        assert_eq!(reads[0].confidence, reads[1].confidence);
        assert_eq!(reads[0].syntax_kind, reads[1].syntax_kind);
        for (read, owner_name) in [(reads[0], "object"), (reads[1], initializer_owner)] {
            let lexical = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Variable && entity.canonical_name == owner_name
                })
                .unwrap();
            if project {
                assert_ne!(read.enclosing, Some(owner));
                assert_ne!(read.enclosing, Some(field.id));
            } else {
                assert_eq!(read.enclosing, Some(lexical.id));
            }
        }
        identities.insert(spelling.to_owned(), variable.id);
    }
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
    let refs = vec![full, name, shape.evidence.source.clone().unwrap()];
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            refs.clone(),
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert!(read.data.execution.is_complete());
    assert_eq!(read.data.chunks.len(), refs.len());
    for (chunk, expected) in read.data.chunks.iter().zip(&refs) {
        assert_eq!(&chunk.reference, expected);
        assert_eq!(
            chunk.bytes,
            text.as_bytes()[usize::try_from(expected.span().start_byte()).unwrap()
                ..usize::try_from(expected.span().end_byte()).unwrap()]
        );
    }
    identities
}

#[test]
fn computed_object_field_and_key_gap_survive_noop_edit_restore_and_durable_reopen() {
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
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service.index_repository(root.path(), &deadline()).unwrap();
    let ids = inspect(&service, &first, SOURCE, false);
    let noop = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, first.generation);
    assert_eq!(inspect(&service, &noop, SOURCE, false), ids);
    let changed = SOURCE.replace("{ [key]", "{ /* λ😀 */ [key]");
    fs::write(root.path().join(PATH), &changed).unwrap();
    let edited = service.index_repository(root.path(), &deadline()).unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(inspect(&service, &edited, &changed, false), ids);
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let restored = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(inspect(&service, &restored, SOURCE, false), ids);
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    for (receipt, text) in [
        (&first, SOURCE),
        (&edited, changed.as_str()),
        (&restored, SOURCE),
    ] {
        assert_eq!(inspect(&reopened, receipt, text, false), ids);
    }
    let noop = reopened.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, restored.generation);
}

#[test]
fn computed_object_bundle_and_key_gap_survive_actual_project_reconciliation() {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(super::typescript_computed_methods::source_project()),
    )
    .unwrap();
    let structural = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let native = inspect(&service, &structural, SOURCE, false);
    let deep = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        deep.diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback"))
    );
    let merged = inspect(&service, &deep, SOURCE, true);
    for key in ["shape", "field"] {
        assert_eq!(merged[key], native[key]);
    }
}
