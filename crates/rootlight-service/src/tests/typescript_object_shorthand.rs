//! Public shorthand bundles retain same-span Definitions and independent reads.
//! Durable indexing preserves source ownership through edits and reopened state.

use super::*;
use rootlight_ir::{ContainerRef, RelationEndpoint};
use std::collections::BTreeMap;

const PATH: &str = "shorthand.ts";
const SOURCE: &str = "const value = 1;\nconst ordinary = value;\nexport const object = { value, [value]: value, ...peer };\n";

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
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
    let start = text.find("value, [value]").unwrap();
    let full = SourceRef::new(
        receipt.repository,
        receipt.generation,
        SourceSpan::new(file.id, start as u64, (start + 5) as u64).unwrap(),
        file.content_hash,
        None,
    );
    let fields = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Field)
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), 2);
    let field = fields
        .iter()
        .copied()
        .find(|field| field.canonical_name == "value")
        .unwrap();
    let computed = fields
        .iter()
        .copied()
        .find(|field| field.canonical_name == "<computed-property>")
        .unwrap();
    assert_eq!(computed.display_name, "[value]");
    assert_eq!(computed.flags, [rootlight_ir::EntityFlag::Synthetic]);
    assert_eq!(computed.container, field.container);
    assert!(document.skipped_regions.iter().any(|gap| {
        gap.domain == rootlight_ir::FactDomain::Relations
            && gap.detail == "typescript-computed-key-identity-unavailable"
            && Some(&gap.source) == computed.evidence.source.as_ref()
            && gap.evidence.source == computed.evidence.source
    }));
    assert_eq!(field.canonical_name, "value");
    assert_eq!(field.evidence.source.as_ref(), Some(&full));
    let Some(ContainerRef::Entity(owner)) = field.container else {
        panic!("shorthand retains its native object owner")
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
                && site.target == (OccurrenceTarget::Resolved { symbol: field.id })
        })
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1);
    assert_eq!(
        definitions[0].syntax_kind,
        "typescript.source_object_shorthand_field.definition"
    );
    assert_eq!(definitions[0].source, full);
    assert_eq!(definitions[0].evidence.source.as_ref(), Some(&full));
    assert_eq!(definitions[0].enclosing, Some(owner));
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
    let explained_shape = service
        .symbol_explain(receipt.generation, owner, &deadline())
        .unwrap();
    assert!(explained_shape.data.execution.is_complete());
    assert_eq!(
        explained_shape
            .data
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: owner })
                && site.syntax_kind == "typescript.source_object_shape.definition"
                && site.source == *shape.evidence.source.as_ref().unwrap())
            .count(),
        1
    );
    assert_eq!(
        explained_shape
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
    let reads = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference && site.source == full)
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 1);
    assert_ne!(reads[0].enclosing, Some(owner));
    assert_ne!(
        reads[0].target,
        OccurrenceTarget::Resolved { symbol: field.id }
    );
    let variable = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "value")
        .unwrap();
    let ordinary_start = text.find("ordinary = value").unwrap() + "ordinary = ".len();
    let ordinary_span =
        SourceSpan::new(file.id, ordinary_start as u64, (ordinary_start + 5) as u64).unwrap();
    let ordinary = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference && site.source.span() == ordinary_span
        })
        .collect::<Vec<_>>();
    assert_eq!(ordinary.len(), 1);
    // Native TierD reads remain spelling candidates without a lexical proof.
    assert_eq!(
        ordinary[0].target,
        OccurrenceTarget::Candidates {
            symbols: vec![variable.id],
            total_count: 1,
            completeness: rootlight_ir::CoverageStatus::Complete,
        }
    );
    assert_eq!(reads[0].target, ordinary[0].target);
    assert_eq!(reads[0].confidence, ordinary[0].confidence);
    assert_eq!(reads[0].syntax_kind, ordinary[0].syntax_kind);
    for (read, owner_name) in [(reads[0], "object"), (ordinary[0], "ordinary")] {
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Variable && entity.canonical_name == owner_name
            })
            .unwrap();
        assert_eq!(read.enclosing, Some(owner.id));
    }
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == rootlight_ir::FactDomain::Entities && gap.source == full)
    );
    let gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.domain == rootlight_ir::FactDomain::Entities
                && gap.detail == "typescript-object-member-structure-unavailable"
        })
        .collect::<Vec<_>>();
    assert!(gaps.is_empty());
    {
        let member = "...peer";
        let start = text.find(member).unwrap();
        let span = SourceSpan::new(file.id, start as u64, (start + member.len()) as u64).unwrap();
        let envelopes = document
            .extensions
            .iter()
            .filter(|row| {
                row.namespace == rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
                    && row.evidence.source.as_ref().is_some_and(|source| {
                        source.span() == span && source.content_hash() == file.content_hash
                    })
            })
            .collect::<Vec<_>>();
        assert_eq!(envelopes.len(), 1);
        let spread = rootlight_ir::decode_typescript_object_spread_envelope(envelopes[0]).unwrap();
        assert_eq!(spread.object, shape.id);
        assert_eq!(
            spread.properties,
            rootlight_ir::TypeScriptObjectSpreadProperties::Unexpanded
        );
        assert_eq!(
            spread.operand,
            SourceSpan::new(file.id, (start + 3) as u64, (start + member.len()) as u64).unwrap()
        );
    }
    let refs = vec![full, shape.evidence.source.clone().unwrap()];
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
    BTreeMap::from([
        ("shape".to_owned(), owner),
        ("field".to_owned(), field.id),
        ("value".to_owned(), variable.id),
    ])
}

#[test]
fn shorthand_definition_and_value_read_survive_merge_noop_edit_restore_and_reopen() {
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
    let ids = inspect(&service, &first, SOURCE);
    let noop = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, first.generation);
    assert_eq!(inspect(&service, &noop, SOURCE), ids);
    let changed = SOURCE.replace("{ value", "{ /* λ😀 */ value");
    fs::write(root.path().join(PATH), &changed).unwrap();
    let edited = service.index_repository(root.path(), &deadline()).unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(inspect(&service, &edited, &changed), ids);
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let restored = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(inspect(&service, &restored, SOURCE), ids);
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    for (receipt, text) in [
        (&first, SOURCE),
        (&edited, changed.as_str()),
        (&restored, SOURCE),
    ] {
        assert_eq!(inspect(&reopened, receipt, text), ids);
    }
    let noop = reopened.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, restored.generation);
}
