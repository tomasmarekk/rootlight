//! Source-constant keys retain native ownership through project reconciliation.
//! Public evidence distinguishes decoded literal identity from unresolved computed keys.

use super::*;
use rootlight_ir::{ContainerRef, RelationEndpoint};
use std::collections::BTreeMap;

const PATH: &str = "literal-keys.ts";
const SOURCE: &str = "const value=1, key='x';\nconst ordinary=value;\nexport const object={ ['--theme-color' as any]: value, [key]: value };\n";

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
    let mut identities = BTreeMap::new();
    let mut reads = Vec::new();
    for (raw, canonical, label, known) in [
        (
            "['--theme-color' as any]",
            "--theme-color",
            "typescript.source_object_computed_literal_field.definition",
            true,
        ),
        (
            "[key]",
            "<computed-property>",
            "typescript.source_object_computed_field.definition",
            false,
        ),
    ] {
        let start = text.find(raw).unwrap();
        let name = at(start, start + raw.len());
        let full = at(start, start + raw.len() + ": value".len());
        let fields = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field && entity.evidence.source.as_ref() == Some(&full)
            })
            .collect::<Vec<_>>();
        assert_eq!(fields.len(), 1);
        let field = fields[0];
        assert_eq!(field.canonical_name, canonical);
        assert_eq!(field.display_name, raw);
        assert_eq!(
            field.flags,
            if known {
                Vec::new()
            } else {
                vec![rootlight_ir::EntityFlag::Synthetic]
            }
        );
        let Some(ContainerRef::Entity(owner)) = field.container else {
            panic!("written key retains its source shape")
        };
        let shape = document
            .entities
            .iter()
            .find(|entity| entity.id == owner)
            .unwrap();
        assert_eq!(shape.kind, EntityKind::Struct);
        assert_eq!(shape.canonical_name, "<object-literal>");
        assert_eq!(shape.container, Some(ContainerRef::File(file.id)));
        let explained = service
            .symbol_explain(receipt.generation, field.id, &deadline())
            .unwrap();
        assert!(explained.data.execution.is_complete());
        assert_eq!(&explained.data.entity, field);
        let definitions = explained
            .data
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == OccurrenceTarget::Resolved { symbol: field.id }
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].syntax_kind, label);
        assert_eq!(definitions[0].source, name);
        assert_eq!(definitions[0].enclosing, Some(owner));
        assert_eq!(definitions[0].evidence.source.as_ref(), Some(&full));
        assert_eq!(
            explained
                .data
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(owner)
                    && edge.object == RelationEndpoint::Entity(field.id)
                    && edge.evidence.source.as_ref() == Some(&full))
                .count(),
            1
        );
        let shape_explain = service
            .symbol_explain(receipt.generation, owner, &deadline())
            .unwrap();
        assert_eq!(
            shape_explain
                .data
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::File(file.id)
                    && edge.object == RelationEndpoint::Entity(owner)
                    && edge.evidence.source == shape.evidence.source)
                .count(),
            1
        );
        let gaps = document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.domain == rootlight_ir::FactDomain::Relations
                    && gap.detail == "typescript-computed-key-identity-unavailable"
                    && gap.source == full
            })
            .collect::<Vec<_>>();
        assert_eq!(gaps.len(), usize::from(!known));
        assert!(
            !document
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == rootlight_ir::FactDomain::Entities && gap.source == full)
        );
        identities.insert(canonical.to_owned(), field.id);
        identities.insert("shape".to_owned(), owner);
        reads.extend([name, full]);
    }
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field)
            .count(),
        2
    );
    let value = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "value")
        .unwrap();
    let ordinary_start = text.find("ordinary=value").unwrap() + "ordinary=".len();
    let member_start = text.find("as any]: value").unwrap() + "as any]: ".len();
    let mut sites = Vec::new();
    for start in [ordinary_start, member_start] {
        let source = at(start, start + 5);
        let matching = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.source == source)
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1);
        let expected = if project {
            OccurrenceTarget::Resolved { symbol: value.id }
        } else {
            OccurrenceTarget::Candidates {
                symbols: vec![value.id],
                total_count: 1,
                completeness: rootlight_ir::CoverageStatus::Complete,
            }
        };
        assert_eq!(matching[0].target, expected);
        sites.push(matching[0]);
    }
    assert_eq!(sites[0].target, sites[1].target);
    assert_eq!(sites[0].confidence, sites[1].confidence);
    if !project {
        for (site, name) in [(sites[0], "ordinary"), (sites[1], "object")] {
            let owner = document
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == name)
                .unwrap();
            assert_eq!(site.enclosing, Some(owner.id));
        }
    }
    let source = service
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
    assert!(source.data.execution.is_complete());
    assert_eq!(source.data.chunks.len(), reads.len());
    for (chunk, reference) in source.data.chunks.iter().zip(&reads) {
        assert_eq!(&chunk.reference, reference);
        assert_eq!(
            chunk.bytes,
            text.as_bytes()[usize::try_from(reference.span().start_byte()).unwrap()
                ..usize::try_from(reference.span().end_byte()).unwrap()]
        );
    }
    identities
}

#[test]
fn literal_and_unproven_keys_survive_native_project_merge_noop_edit_restore_and_reopen() {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let project = super::typescript_computed_methods::source_project();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        4,
        paths.state_dir(),
        project.clone(),
        &deadline(),
    )
    .unwrap();
    let structural = service.index_repository(root.path(), &deadline()).unwrap();
    let ids = inspect(&service, &structural, SOURCE, false);
    let first = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        first
            .diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback"))
    );
    assert_eq!(inspect(&service, &first, SOURCE, true), ids);
    let noop = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(noop.generation, first.generation);
    let changed = SOURCE.replace("{ ['--theme", "{ /* λ😀 */ ['--theme");
    fs::write(root.path().join(PATH), &changed).unwrap();
    let edited = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &edited, &changed, true), ids);
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let restored = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &restored, SOURCE, true), ids);
    drop(service);
    let mut reopened = FirstSliceService::new_durable_with_project_analyzer(
        4,
        paths.state_dir(),
        project,
        &deadline(),
    )
    .unwrap();
    assert_eq!(inspect(&reopened, &restored, SOURCE, true), ids);
    let noop = reopened
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(noop.generation, restored.generation);
}
