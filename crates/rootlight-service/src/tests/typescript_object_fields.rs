//! Written object bundles survive ordinary indexing, edits, and durable reopen.
//! Public queries and byte reads distinguish declared Fields from spread operations.

use super::*;
use rootlight_ir::{ContainerRef, EntityFlag, RelationEndpoint};
use std::collections::{BTreeMap, BTreeSet};

const PATH: &str = "objects.ts";
const SOURCE: &str = concat!(
    "// λ😀 physical source\r\n",
    "const value = 1;\r\nconst shorthand = value;\r\nconst spread = {};\r\n",
    "export const object = {\r\n",
    "  plain: value,\r\n  'quoted-key': value,\r\n  4: value,\r\n",
    "  nested: { child: value },\r\n",
    "  [value]: value,\r\n  shorthand,\r\n  ...spread\r\n};\r\n",
    "const bare = plain;\r\n",
);

fn encoded(text: &str) -> Vec<u8> {
    std::iter::once(0xfeff)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
) -> BTreeMap<String, SymbolId> {
    let raw = encoded(text);
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == PATH)
        .unwrap();
    assert_eq!(file.encoding, "utf-16le");
    assert_eq!(file.content_hash, content_hash(&raw));
    assert_eq!(file.byte_length, u64::try_from(raw.len()).unwrap());
    let reference = |start: usize, end: usize| {
        let physical =
            |offset: usize| u64::try_from(2 + text[..offset].encode_utf16().count() * 2).unwrap();
        SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(file.id, physical(start), physical(end)).unwrap(),
            content_hash(&raw),
            None,
        )
    };
    let mut reads = vec![file.evidence.source.clone().unwrap()];
    let mut identities = BTreeMap::new();
    let mut shapes = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Struct && entity.canonical_name == "<object-literal>"
        })
        .collect::<Vec<_>>();
    shapes.sort_by_key(|shape| shape.evidence.source.as_ref().unwrap().span());
    assert_eq!(shapes.len(), 3);
    for (ordinal, shape) in shapes.into_iter().enumerate() {
        assert_eq!(shape.flags, [EntityFlag::Synthetic]);
        assert_eq!(shape.container, Some(ContainerRef::File(file.id)));
        let full = shape.evidence.source.as_ref().unwrap();
        assert_eq!(full.generation(), receipt.generation);
        assert_eq!(full.content_hash(), file.content_hash);
        let explained = service
            .symbol_explain(receipt.generation, shape.id, &deadline())
            .unwrap();
        assert!(explained.data.execution.is_complete());
        assert_eq!(&explained.data.entity, shape);
        assert!(explained.data.signature.is_none());
        let definitions = explained
            .data
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: shape.id })
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].syntax_kind,
            "typescript.source_object_shape.definition"
        );
        assert_eq!(&definitions[0].source, full);
        assert_eq!(definitions[0].enclosing, None);
        assert_eq!(definitions[0].evidence.source.as_ref(), Some(full));
        assert_eq!(
            explained
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::File(file.id)
                        && edge.object == RelationEndpoint::Entity(shape.id)
                        && edge.evidence.source.as_ref() == Some(full)
                })
                .count(),
            1
        );
        identities.insert(format!("shape:{ordinal}"), shape.id);
        reads.push(full.clone());
    }
    let nested_start = text.find("nested: ").unwrap();
    let nested_end = nested_start + text[nested_start..].find("},").unwrap() + 1;
    let nested = &text[nested_start..nested_end];
    for (canonical, name, pair) in [
        ("plain", "plain", "plain: value"),
        ("quoted-key", "'quoted-key'", "'quoted-key': value"),
        ("4", "4", "4: value"),
        ("nested", "nested", nested),
        ("child", "child", "child: value"),
        ("shorthand", "shorthand", "shorthand,"),
        ("<computed-property>", "[value]", "[value]: value"),
    ] {
        let shorthand = canonical == "shorthand";
        let computed = canonical == "<computed-property>";
        let start = if shorthand {
            text.rfind(pair).unwrap()
        } else {
            text.find(pair).unwrap()
        };
        let name_source = reference(start, start + name.len());
        let full = reference(
            start,
            start + if shorthand { name.len() } else { pair.len() },
        );
        let fields = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && entity.canonical_name == canonical
                    && entity.evidence.source.as_ref() == Some(&full)
            })
            .collect::<Vec<_>>();
        assert_eq!(fields.len(), 1, "one exact object Field for {canonical}");
        let field = fields[0];
        assert_eq!(field.flags.contains(&EntityFlag::Synthetic), computed);
        assert_eq!(field.display_name, name);
        let Some(ContainerRef::Entity(owner)) = field.container else {
            panic!("Field has its exact source shape")
        };
        let explained = service
            .symbol_explain(receipt.generation, field.id, &deadline())
            .unwrap();
        assert!(explained.data.execution.is_complete());
        assert_eq!(&explained.data.entity, field);
        assert!(explained.data.signature.is_none());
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
        assert_eq!(definitions[0].source, name_source);
        assert_eq!(definitions[0].enclosing, Some(owner));
        assert_eq!(definitions[0].evidence.source.as_ref(), Some(&full));
        assert_eq!(
            explained
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(owner)
                        && edge.object == RelationEndpoint::Entity(field.id)
                        && edge.evidence.source.as_ref() == Some(&full)
                })
                .count(),
            1
        );
        let value_reads = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.source == name_source)
            .collect::<Vec<_>>();
        if shorthand {
            assert_eq!(
                definitions[0].syntax_kind,
                "typescript.source_object_shorthand_field.definition"
            );
            assert_eq!(value_reads.len(), 1);
            assert_eq!(
                value_reads[0].syntax_kind,
                "typescript.identifier.reference"
            );
            assert_ne!(value_reads[0].enclosing, Some(owner));
            assert_ne!(value_reads[0].enclosing, Some(field.id));
        } else {
            assert!(value_reads.is_empty());
        }
        if computed {
            assert_eq!(field.flags, [EntityFlag::Synthetic]);
            assert_eq!(
                definitions[0].syntax_kind,
                "typescript.source_object_computed_field.definition"
            );
            assert!(document.skipped_regions.iter().any(|gap| {
                gap.domain == rootlight_ir::FactDomain::Relations
                    && gap.detail == "typescript-computed-key-identity-unavailable"
                    && gap.source == full
                    && gap.evidence.source.as_ref() == Some(&full)
            }));
        }
        identities.insert(format!("field:{canonical}"), field.id);
        reads.extend([name_source, full]);
    }
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field)
            .count(),
        7
    );
    let member_gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.detail == "typescript-object-member-structure-unavailable"
                && gap.domain == rootlight_ir::FactDomain::Entities
        })
        .collect::<Vec<_>>();
    assert!(member_gaps.is_empty());
    {
        let member = "...spread";
        let start = text.find(member).unwrap();
        let full = reference(start, start + member.len());
        let envelopes = document
            .extensions
            .iter()
            .filter(|row| {
                row.namespace == rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
                    && row.evidence.source.as_ref() == Some(&full)
            })
            .collect::<Vec<_>>();
        assert_eq!(envelopes.len(), 1);
        let spread = rootlight_ir::decode_typescript_object_spread_envelope(envelopes[0]).unwrap();
        assert_eq!(
            spread.properties,
            rootlight_ir::TypeScriptObjectSpreadProperties::Unexpanded
        );
        assert_eq!(
            spread.operand,
            reference(start + 3, start + member.len()).span()
        );
        let owner = document
            .entities
            .iter()
            .find(|entity| entity.id == spread.object)
            .unwrap();
        assert_eq!(owner.kind, EntityKind::Struct);
        assert_eq!(owner.canonical_name, "<object-literal>");
        let outer = owner.evidence.source.as_ref().unwrap().span();
        assert!(outer.start_byte() < full.span().start_byte());
        assert!(full.span().end_byte() < outer.end_byte());
        reads.push(full);
    }
    let bundle = identities.values().copied().collect::<BTreeSet<_>>();
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.role != OccurrenceRole::Definition
                && match &site.target {
                    OccurrenceTarget::Resolved { symbol } => bundle.contains(symbol),
                    OccurrenceTarget::Candidates { symbols, .. } =>
                        symbols.iter().any(|symbol| bundle.contains(symbol)),
                    _ => false,
                })
    );
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference
                && site.syntactic_text_hash == content_hash(b"value"))
            .count(),
        7
    );
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
    for batch in reads.chunks(16) {
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                batch.to_vec(),
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0)
                    .with_encoding(SourceEncoding::Bytes),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), batch.len());
        for (chunk, expected) in read.data.chunks.iter().zip(batch) {
            assert_eq!(&chunk.reference, expected);
            assert_eq!(
                chunk.bytes,
                raw[usize::try_from(expected.span().start_byte()).unwrap()
                    ..usize::try_from(expected.span().end_byte()).unwrap()]
            );
        }
    }
    identities
}

#[test]
fn object_fields_and_member_gaps_survive_noop_value_edits_restore_and_reopen() {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), encoded(SOURCE)).unwrap();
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
    let expected = inspect(&service, &first, SOURCE);
    let noop = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, first.generation);
    assert_eq!(inspect(&service, &noop, SOURCE), expected);
    let changed = SOURCE.replace("child: value", "/* body λ😀 */ child: value");
    fs::write(root.path().join(PATH), encoded(&changed)).unwrap();
    let edited = service.index_repository(root.path(), &deadline()).unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(inspect(&service, &edited, &changed), expected);
    fs::write(root.path().join(PATH), encoded(SOURCE)).unwrap();
    let restored = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(inspect(&service, &restored, SOURCE), expected);
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    assert_eq!(
        reopened.active_generation_for(restored.repository),
        Some(restored.generation)
    );
    for (receipt, text) in [
        (&first, SOURCE),
        (&edited, changed.as_str()),
        (&restored, SOURCE),
    ] {
        assert_eq!(inspect(&reopened, receipt, text), expected);
    }
    let noop = reopened.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, restored.generation);
}
