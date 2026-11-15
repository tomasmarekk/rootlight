//! Native computed-key expressions remain queryable across stored generations.
//! Expression evidence preserves source and uncertainty independently of key proofs.

use super::*;
use rootlight_ir::{
    TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE, TypeScriptObjectKeyValue,
    decode_typescript_object_key_expression_envelope,
};
use rootlight_query::{
    QueryBudget, TypeScriptObjectKeyExpressionReadRequest,
    read_typescript_object_key_expression_page,
};
use rootlight_storage::{GenerationBudget, GenerationContext, GenerationReadLimit};
use std::collections::BTreeMap;

const PATH: &str = "keys.ts";
const MEMBERS: &str = "{ [options.attr]: options.value, ['plain' as any]: options.value, [keyOf(options)]: options.value }";
const SOURCE: &str = concat!(
    "export function suite() {\n",
    "  function make(options: any) {\n",
    "    return { [options.attr]: options.value, ['plain' as any]: options.value, [keyOf(options)]: options.value };\n",
    "  }\n",
    "  return make;\n",
    "}\n",
);

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
    paths: Option<&RuntimePaths>,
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
    let expected: &[&str] = if text.contains(MEMBERS) {
        &["options.attr", "'plain' as any", "keyOf(options)"]
    } else {
        &[]
    };
    let mut identities = BTreeMap::new();
    let mut warm = BTreeMap::new();
    let mut reads = Vec::new();
    for envelope in document.extensions.iter().filter(|row| {
        row.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
            && row
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == file.id)
    }) {
        let expression = decode_typescript_object_key_expression_envelope(envelope).unwrap();
        assert_eq!(expression.value, TypeScriptObjectKeyValue::Unevaluated);
        let full = envelope.evidence.source.as_ref().unwrap();
        assert_eq!(full.repository(), receipt.repository);
        assert_eq!(full.generation(), receipt.generation);
        assert_eq!(full.content_hash(), file.content_hash);
        let source = |span| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                span,
                file.content_hash,
                None,
            )
        };
        let expression_source = source(expression.expression);
        let bracket_source = source(expression.bracketed_name);
        let raw = &text[usize::try_from(expression.expression.start_byte()).unwrap()
            ..usize::try_from(expression.expression.end_byte()).unwrap()];
        assert!(expected.contains(&raw), "unexpected expression: {raw}");
        let field = document
            .entities
            .iter()
            .find(|row| row.id == expression.field)
            .unwrap();
        assert_eq!(field.kind, EntityKind::Field);
        assert_eq!(field.provenance, envelope.provenance);
        assert_eq!(field.evidence.source.as_ref(), Some(full));
        let definitions = document
            .occurrences
            .iter()
            .filter(|row| {
                row.role == OccurrenceRole::Definition
                    && row.target == OccurrenceTarget::Resolved { symbol: field.id }
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].source, bracket_source);
        let producer = document
            .provenance
            .iter()
            .find(|row| row.id == envelope.provenance)
            .unwrap();
        assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Parser);
        assert_eq!(producer.tier, AnalysisTier::TierD);
        let gaps = document
            .skipped_regions
            .iter()
            .filter(|row| {
                row.detail == "typescript-computed-key-identity-unavailable" && row.source == *full
            })
            .count();
        assert_eq!(gaps, usize::from(raw != "'plain' as any"));
        if raw == "'plain' as any" {
            assert_eq!(field.canonical_name, "plain");
        } else {
            assert_eq!(field.canonical_name, "<computed-property>");
        }
        assert!(identities.insert(raw.to_owned(), field.id).is_none());
        assert!(
            warm.insert(envelope.id, (full.clone(), expression))
                .is_none()
        );
        reads.extend([full.clone(), bracket_source, expression_source]);
    }
    assert_eq!(identities.len(), expected.len());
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
        for (chunk, reference) in result.data.chunks.iter().zip(&reads) {
            assert_eq!(&chunk.reference, reference);
            assert_eq!(
                chunk.bytes,
                text.as_bytes()[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
    }
    if let Some(paths) = paths {
        let cancellation = deadline();
        let context = GenerationContext::new(&cancellation, GenerationBudget::default());
        let directory = paths
            .state_dir()
            .join("first-slice/repositories")
            .join(receipt.repository.to_string())
            .join(receipt.generation.to_string());
        let reader = rootlight_catalog::OracleReader::open_in(&directory, &context).unwrap();
        let mut after = None;
        let mut cold = BTreeMap::new();
        loop {
            let request = TypeScriptObjectKeyExpressionReadRequest::new(
                receipt.repository,
                receipt.generation,
                file.id,
                GenerationReadLimit::new(1).unwrap(),
            );
            let request = after.map_or(request, |cursor| request.with_after(cursor));
            let page = read_typescript_object_key_expression_page(
                &reader,
                request,
                &context,
                QueryBudget::default(),
            )
            .unwrap();
            for record in page.expressions() {
                assert!(
                    cold.insert(record.id(), (record.source().clone(), *record.expression()))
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
    }
    identities
}

#[test]
fn native_key_expressions_survive_noop_prefix_removal_restore_and_cold_queries() {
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
    let identities = inspect(&service, &first, SOURCE, Some(&paths));
    let noop = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, first.generation);
    let changed = format!("// λ😀\r\n{SOURCE}");
    fs::write(root.path().join(PATH), &changed).unwrap();
    let edited = service.index_repository(root.path(), &deadline()).unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(
        inspect(&service, &edited, &changed, Some(&paths)),
        identities
    );
    let removed = SOURCE.replace(MEMBERS, "{ plain: options.value }");
    assert_ne!(removed, SOURCE);
    fs::write(root.path().join(PATH), &removed).unwrap();
    let removed_receipt = service.index_repository(root.path(), &deadline()).unwrap();
    assert!(inspect(&service, &removed_receipt, &removed, Some(&paths)).is_empty());
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let restored = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(
        inspect(&service, &restored, SOURCE, Some(&paths)),
        identities
    );
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    for (receipt, text) in [
        (&first, SOURCE),
        (&edited, changed.as_str()),
        (&restored, SOURCE),
    ] {
        assert_eq!(inspect(&reopened, receipt, text, Some(&paths)), identities);
    }
    assert!(inspect(&reopened, &removed_receipt, &removed, Some(&paths)).is_empty());
    let noop = reopened.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, restored.generation);
}

#[test]
fn native_key_expressions_survive_project_reconciliation_without_static_key_claims() {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), SOURCE).unwrap();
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
    let native = inspect(&service, &structural, SOURCE, None);
    let deep = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        deep.diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback"))
    );
    assert_eq!(inspect(&service, &deep, SOURCE, None), native);
}
