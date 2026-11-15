//! Supported Parameter-member keys expose their runtime input through durable queries.
//! Reconciliation preserves actual project bindings or restores explicit uncertainty.

use super::*;
use rootlight_ir::{
    ContainerRef, EntityFlag, FactDomain, TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE,
    TypeScriptObjectKeyValue, decode_typescript_object_key_expression_envelope,
};
use rootlight_query::{
    QueryBudget, TypeScriptObjectKeyExpressionReadRequest,
    read_typescript_object_key_expression_page,
};
use rootlight_storage::{GenerationBudget, GenerationContext, GenerationReadLimit};
use std::collections::BTreeMap;

const PATH: &str = "runtime-keys.ts";
const SOURCE: &str = concat!(
    "export function suite() {\n",
    "  function make(options: any) {\n",
    "    return { [options.attr]: options.value, [options.other]: 1, [keyOf(options)]: 2 };\n",
    "  }\n",
    "  return make;\n",
    "}\n",
);

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
    paths: &RuntimePaths,
    expected_runtime: usize,
) -> BTreeMap<String, SymbolId> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document.files.iter().find(|row| row.path == PATH).unwrap();
    assert_eq!(file.content_hash, content_hash(text.as_bytes()));
    let mut warm = BTreeMap::new();
    let mut inputs = BTreeMap::new();
    let mut runtime = 0;
    for envelope in document
        .extensions
        .iter()
        .filter(|row| row.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE)
    {
        let proof = decode_typescript_object_key_expression_envelope(envelope).unwrap();
        let full = envelope.evidence.source.as_ref().unwrap();
        let raw = &text[usize::try_from(proof.expression.start_byte()).unwrap()
            ..usize::try_from(proof.expression.end_byte()).unwrap()];
        let field = document
            .entities
            .iter()
            .find(|row| row.id == proof.field)
            .unwrap();
        assert_eq!(field.canonical_name, "<computed-property>");
        assert!(field.flags.contains(&EntityFlag::Synthetic));
        assert_eq!(field.evidence.source.as_ref(), Some(full));
        let gaps = document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.detail == "typescript-computed-key-identity-unavailable"
                    && gap.source == *full
                    && gap.domain == FactDomain::Relations
            })
            .count();
        match proof.value {
            TypeScriptObjectKeyValue::Unevaluated => {
                assert_eq!(gaps, 1);
                assert_eq!(envelope.version, "1");
            }
            TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
                parameter,
                receiver,
                member_name,
            } => {
                runtime += 1;
                assert_eq!(envelope.version, "2");
                assert_eq!(gaps, 0);
                let parameter = document
                    .entities
                    .iter()
                    .find(|row| row.id == parameter)
                    .unwrap();
                assert_eq!(parameter.kind, EntityKind::Parameter);
                assert_eq!(parameter.canonical_name, "options");
                let Some(ContainerRef::Entity(function)) = parameter.container else {
                    panic!("actual callable owner")
                };
                let sites = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference && site.source.span() == receiver
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(sites[0].enclosing, Some(function));
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: parameter.id
                    }
                );
                assert_eq!(
                    &text[usize::try_from(receiver.start_byte()).unwrap()
                        ..usize::try_from(receiver.end_byte()).unwrap()],
                    "options"
                );
                assert!(matches!(
                    &text[usize::try_from(member_name.start_byte()).unwrap()
                        ..usize::try_from(member_name.end_byte()).unwrap()],
                    "attr" | "other"
                ));
                assert!(inputs.insert(raw.to_owned(), parameter.id).is_none());
            }
        }
        assert!(warm.insert(envelope.id, (full.clone(), proof)).is_none());
    }
    assert_eq!(runtime, expected_runtime);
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
        for row in page.expressions() {
            assert!(
                cold.insert(row.id(), (row.source().clone(), *row.expression()))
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
    inputs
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
            .all(|row| !row.code.ends_with("-fallback"))
    );
    let inputs = inspect(&service, &first, SOURCE, &paths, 2);
    let noop = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(noop.generation, first.generation);
    let changed = format!("// λ😀\r\n{SOURCE}");
    fs::write(root.path().join(PATH), &changed).unwrap();
    let edited = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &edited, &changed, &paths, 2), inputs);
    let removed = SOURCE.replace(
        "[options.attr]: options.value, [options.other]: 1, [keyOf(options)]: 2",
        "plain: options.value",
    );
    fs::write(root.path().join(PATH), &removed).unwrap();
    let removed_receipt = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert!(inspect(&service, &removed_receipt, &removed, &paths, 0).is_empty());
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let restored = service
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(inspect(&service, &restored, SOURCE, &paths, 2), inputs);
    drop(service);
    let mut reopened = open(policy, &paths, mode);
    for (receipt, text, expected) in [
        (&first, SOURCE, 2),
        (&edited, changed.as_str(), 2),
        (&removed_receipt, removed.as_str(), 0),
        (&restored, SOURCE, 2),
    ] {
        let observed = inspect(&reopened, receipt, text, &paths, expected);
        if expected == 2 {
            assert_eq!(observed, inputs);
        }
    }
    let noop = reopened
        .index_repository_with_mode(root.path(), mode, &deadline())
        .unwrap();
    assert_eq!(noop.generation, restored.generation);
}

#[test]
fn runtime_keys_survive_native_edit_remove_restore_and_cold_queries() {
    durable(FirstSliceIndexMode::Structural);
}

#[test]
fn runtime_keys_preserve_project_parameter_convention_and_durable_queries() {
    durable(FirstSliceIndexMode::Deep);
}

#[test]
fn reconciliation_retracts_runtime_outcome_when_current_binding_disappears() {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let mut service =
        FirstSliceService::new_with_storage(2, MAX_RETAINED_SOURCE_BYTES, None, None).unwrap();
    let receipt = service.index_repository(root.path(), &deadline()).unwrap();
    let native = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap()
        .document()
        .clone();
    let documents = [native.clone()];
    let shapes =
        crate::native_type_shapes::NativeTypeShapes::collect(&documents, &deadline()).unwrap();
    let envelope = native
        .extensions
        .iter()
        .find(|row| {
            row.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
                && matches!(
                    decode_typescript_object_key_expression_envelope(row)
                        .unwrap()
                        .value,
                    TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. }
                )
        })
        .unwrap();
    let proof = decode_typescript_object_key_expression_envelope(envelope).unwrap();
    let TypeScriptObjectKeyValue::RuntimeDependentParameterMember { receiver, .. } = proof.value
    else {
        unreachable!()
    };
    let mut project = native.clone();
    project
        .occurrences
        .retain(|site| !(site.role == OccurrenceRole::Reference && site.source.span() == receiver));
    let retained = shapes
        .retain(project, &rootlight_ir::IrLimits::default(), &deadline())
        .unwrap();
    let current = retained
        .extensions
        .iter()
        .find(|row| {
            row.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
                && decode_typescript_object_key_expression_envelope(row)
                    .unwrap()
                    .field
                    == proof.field
        })
        .unwrap();
    assert_eq!(
        decode_typescript_object_key_expression_envelope(current)
            .unwrap()
            .value,
        TypeScriptObjectKeyValue::Unevaluated
    );
    assert_eq!(current.version, "1");
    assert_eq!(
        retained
            .skipped_regions
            .iter()
            .filter(
                |gap| gap.detail == "typescript-computed-key-identity-unavailable"
                    && Some(&gap.source) == envelope.evidence.source.as_ref()
            )
            .count(),
        1
    );
    assert_eq!(retained.entities, native.entities);
}
