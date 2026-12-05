//! Native anonymous type bundles survive project reconciliation and durable source reads.
use super::*;
use rootlight_ir::{ContainerRef, EntityFlag, RelationEndpoint};
use std::collections::{BTreeMap, BTreeSet};

const ORIGINALS: &[(&str, &[u8])] = &[
    (
        "packages/compiler-sfc/src/compileScript.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/packages/compiler-sfc/src/compileScript.ts.fixture"
        ),
    ),
    (
        "src/compiler/parser/text-parser.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/src/compiler/parser/text-parser.ts"
        ),
    ),
    (
        "src/core/vdom/helpers/update-listeners.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/src/core/vdom/helpers/update-listeners.ts"
        ),
    ),
    (
        "src/platforms/web/runtime/components/transition-group.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_intersection_properties/src/platforms/web/runtime/components/transition-group.ts"
        ),
    ),
    (
        "src/shared/util.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_calls/vue-util.ts"
        ),
    ),
    (
        "src/types/options.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/vue_typescript_parser/options.ts"
        ),
    ),
    (
        "src/types/vnode.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_interface_properties/src/types/vnode.ts"
        ),
    ),
    (
        "test/test-env.d.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_variable_type_properties/test/test-env.d.ts"
        ),
    ),
    (
        "test/transition/transition.spec.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/test/transition/transition.spec.ts"
        ),
    ),
    (
        "test/unit/features/v3/apiLifecycle.spec.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/test/unit/features/v3/apiLifecycle.spec.ts"
        ),
    ),
    (
        "test/unit/features/v3/apiWatch.spec.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/test/unit/features/v3/apiWatch.spec.ts"
        ),
    ),
    (
        "test/unit/features/v3/reactivity/computed.spec.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/test/unit/features/v3/reactivity/computed.spec.ts"
        ),
    ),
    (
        "test/unit/features/v3/reactivity/reactive.spec.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/test/unit/features/v3/reactivity/reactive.spec.ts"
        ),
    ),
    (
        "test/unit/features/v3/reactivity/ref.spec.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_variable_type_properties/test/unit/features/v3/reactivity/ref.spec.ts"
        ),
    ),
    (
        "test/unit/features/v3/reactivity/shallowReactive.spec.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/test/unit/features/v3/reactivity/shallowReactive.spec.ts"
        ),
    ),
    (
        "types/options.d.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/types/options.d.ts"
        ),
    ),
    (
        "types/test/async-component-test.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/types/test/async-component-test.ts"
        ),
    ),
    (
        "types/test/setup-helpers-test.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/types/test/setup-helpers-test.ts"
        ),
    ),
    (
        "types/test/v3/define-component-test.tsx",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_signature_proof/define-component-test.tsx"
        ),
    ),
    (
        "types/test/v3/reactivity-test.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/types/test/v3/reactivity-test.ts"
        ),
    ),
    (
        "types/test/v3/setup-test.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/types/test/v3/setup-test.ts"
        ),
    ),
    (
        "types/test/v3/watch-test.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/types/test/v3/watch-test.ts"
        ),
    ),
    (
        "types/v3-component-options.d.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_generic_type_parameter_uses/v3-component-options.d.ts"
        ),
    ),
    (
        "types/v3-component-props.d.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/types/v3-component-props.d.ts"
        ),
    ),
    (
        "types/v3-component-public-instance.d.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/types/v3-component-public-instance.d.ts"
        ),
    ),
    (
        "types/v3-define-component.d.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_generic_type_parameter_uses/v3-define-component.d.ts"
        ),
    ),
    (
        "types/vue.d.ts",
        include_bytes!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/types/vue.d.ts"
        ),
    ),
];
const EDIT_PATH: &str = "types/test/setup-helpers-test.ts";
const PREFIX: &[u8] = b"// source shape identity survives an unrelated prefix comment\n";

fn assert_generation(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    prefix: &[u8],
) -> BTreeMap<(String, u64), (SymbolId, SymbolId)> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let obligations: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_source_type_shapes/OBLIGATIONS.json"
    )).unwrap();
    let rows = obligations["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 99);
    let mut identities = BTreeMap::new();
    let mut shape_ids = BTreeSet::new();
    let mut pattern_sites = 0;
    let mut reads = Vec::new();
    let mut bundle = BTreeSet::new();
    for row in rows {
        let path = row["path"].as_str().unwrap();
        let original = ORIGINALS.iter().find(|case| case.0 == path).unwrap().1;
        let offset = if path == EDIT_PATH { prefix.len() } else { 0 };
        let raw = if path == EDIT_PATH {
            [prefix, original].concat()
        } else {
            original.to_vec()
        };
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_eq!(file.content_hash, content_hash(&raw));
        let at = |key: &str| {
            let range = row[key].as_array().unwrap();
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(
                    file.id,
                    range[0].as_u64().unwrap() + u64::try_from(offset).unwrap(),
                    range[1].as_u64().unwrap() + u64::try_from(offset).unwrap(),
                )
                .unwrap(),
                content_hash(&raw),
                None,
            )
        };
        let name_ref = at("NAME");
        let full = at("FULL");
        let shape_full = at("object_type");
        let sites = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == name_ref)
            .collect::<Vec<_>>();
        assert_eq!(
            sites.len(),
            1,
            "own source member {path} {:?}",
            name_ref.span()
        );
        let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
            panic!("written member resolves to its own Field")
        };
        let field = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(field.kind, EntityKind::Field);
        assert_eq!(field.language, "typescript");
        assert!(!field.flags.contains(&EntityFlag::Synthetic));
        assert_eq!(field.evidence.source.as_ref(), Some(&full));
        assert_eq!(sites[0].evidence.source.as_ref(), Some(&full));
        let expected_name = if row["name_kind"] == "string" {
            row["name"].as_str().unwrap().trim_matches('\'')
        } else {
            row["name"].as_str().unwrap()
        };
        assert_eq!(field.canonical_name, expected_name);
        let Some(ContainerRef::Entity(owner)) = field.container else {
            panic!("member requires the actual anonymous Struct")
        };
        let shape = document
            .entities
            .iter()
            .find(|entity| entity.id == owner)
            .unwrap();
        assert_eq!(shape.kind, EntityKind::Struct);
        assert_eq!(shape.flags, [EntityFlag::Synthetic]);
        assert_eq!(shape.container, Some(ContainerRef::File(file.id)));
        assert_eq!(shape.evidence.source.as_ref(), Some(&shape_full));
        let pattern = row["pattern"].as_bool().unwrap();
        pattern_sites += usize::from(pattern);
        assert_eq!(
            shape.canonical_name,
            if pattern {
                "<type-pattern>"
            } else {
                "<type-literal>"
            }
        );
        assert_eq!(sites[0].enclosing, Some(owner));
        let root_sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: owner })
            })
            .collect::<Vec<_>>();
        assert_eq!(root_sites.len(), 1);
        assert_eq!(root_sites[0].source, shape_full);
        assert_eq!(root_sites[0].enclosing, None);
        assert_eq!(
            root_sites[0].syntax_kind,
            if pattern {
                "typescript.pattern_type_shape.definition"
            } else {
                "typescript.source_type_shape.definition"
            }
        );
        for (subject, object, evidence) in [
            (RelationEndpoint::File(file.id), owner, &shape_full),
            (RelationEndpoint::Entity(owner), symbol, &full),
        ] {
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == subject
                        && edge.object == RelationEndpoint::Entity(object)
                        && edge.evidence.source.as_ref() == Some(evidence))
                    .count(),
                1
            );
        }
        let explain = service
            .symbol_explain(receipt.generation, owner, &deadline())
            .unwrap();
        assert!(explain.data.execution.is_complete());
        assert_eq!(&explain.data.entity, shape);
        assert!(
            explain.data.signature.is_none(),
            "FULL source metadata is not a callable Signature"
        );
        assert!(
            identities
                .insert(
                    (path.to_owned(), row["NAME"][0].as_u64().unwrap()),
                    (symbol, owner)
                )
                .is_none()
        );
        shape_ids.insert(owner);
        bundle.extend([symbol, owner]);
        for reference in [name_ref, full, shape_full] {
            let start = usize::try_from(reference.span().start_byte()).unwrap();
            let end = usize::try_from(reference.span().end_byte()).unwrap();
            reads.push((reference, raw[start..end].to_vec()));
        }
    }
    assert_eq!(identities.len(), 99);
    assert_eq!(shape_ids.len(), 68);
    assert_eq!(pattern_sites, 13);
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.role != OccurrenceRole::Definition
                && match &site.target {
                    OccurrenceTarget::Resolved { symbol } => bundle.contains(symbol),
                    OccurrenceTarget::Candidates { symbols, .. } =>
                        symbols.iter().any(|id| bundle.contains(id)),
                    _ => false,
                })
    );
    for batch in reads.chunks(16) {
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                batch.iter().map(|row| row.0.clone()).collect(),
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
        for (chunk, (reference, bytes)) in read.data.chunks.iter().zip(batch) {
            assert_eq!(&chunk.reference, reference);
            assert_eq!(&chunk.bytes, bytes);
        }
    }
    identities
}

#[test]
fn anonymous_type_members_survive_project_merge_edits_and_durable_reopen() {
    let source = durable_test_tempdir();
    for (path, raw) in ORIGINALS {
        let file = source.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, raw).unwrap();
    }
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(
        Some("version = \"1.3\"\n[storage]\nretained_generations = 4\n"),
        4,
    )
    .unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let expected = assert_generation(&service, &first, &[]);
    let noop = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(noop.generation, first.generation);
    let original = ORIGINALS.iter().find(|case| case.0 == EDIT_PATH).unwrap().1;
    fs::write(source.path().join(EDIT_PATH), [PREFIX, original].concat()).unwrap();
    let edited = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(assert_generation(&service, &edited, PREFIX), expected);
    fs::write(source.path().join(EDIT_PATH), original).unwrap();
    let restored = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(assert_generation(&service, &restored, &[]), expected);
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    for (receipt, prefix) in [(&first, &[][..]), (&edited, PREFIX), (&restored, &[][..])] {
        assert_eq!(assert_generation(&reopened, receipt, prefix), expected);
    }
    let noop = reopened
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(noop.generation, restored.generation);
}

#[test]
fn type_literal_methods_survive_deep_project_reconciliation() {
    assert_type_literal_method_graph(true);
}

#[test]
fn type_literal_methods_have_declaration_edges_in_structural_fallback() {
    assert_type_literal_method_graph(false);
}

fn assert_type_literal_method_graph(with_project_analyzer: bool) {
    const SOURCE: &str = concat!(
        "export interface Carrier {\n",
        "  compile(seed: string): {\n",
        "    count<T>(input: T): T;\n",
        "    count(input: number): number;\n",
        "    state: number;\n",
        "  };\n",
        "  direct(input: string): number;\n",
        "}\n",
        "interface Value { label: string }\n",
        "interface Callable {\n",
        "  (item: { nested(inner: number): void }, outer: number): Value\n",
        "}\n",
    );
    let source = durable_test_tempdir();
    fs::write(source.path().join("carrier.ts"), SOURCE).unwrap();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(None, 2).unwrap();
    let open = || {
        if with_project_analyzer {
            FirstSliceService::new_durable_with_project_analyzer(
                2,
                paths.state_dir(),
                super::typescript_computed_methods::source_project(),
                &deadline(),
            )
        } else {
            FirstSliceService::new_durable_with_policy(
                policy.clone(),
                paths.state_dir(),
                &deadline(),
            )
        }
        .unwrap()
    };
    let mut service = open();
    let receipt = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    drop(service);
    let reopened = open();
    let snapshot = reopened
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let source_range = |source: &SourceRef| source.span().start_byte()..source.span().end_byte();
    let at = |context: &str, token: &str| {
        let start = SOURCE.find(context).unwrap() + context.find(token).unwrap();
        u64::try_from(start).unwrap()..u64::try_from(start + token.len()).unwrap()
    };
    let source_hash = content_hash(SOURCE.as_bytes());
    let exact_entity = |kind, name: &str, extent: std::ops::Range<u64>| {
        let matches = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == kind
                    && entity.canonical_name == name
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source_range(source) == extent)
            })
            .collect::<Vec<_>>();
        let [entity] = matches.as_slice() else {
            panic!("one native {kind:?} {name} at {extent:?}: {matches:?}");
        };
        assert_eq!(entity.tier, rootlight_ir::AnalysisTier::TierD);
        assert_eq!(
            entity.evidence.source.as_ref().unwrap().content_hash(),
            source_hash
        );
        *entity
    };
    let carrier_literal =
        "{\n    count<T>(input: T): T;\n    count(input: number): number;\n    state: number;\n  }";
    let shape = exact_entity(
        EntityKind::Struct,
        "<type-literal>",
        at(carrier_literal, carrier_literal),
    );
    let methods = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "count")
        .collect::<Vec<_>>();
    assert_eq!(methods.len(), 2);
    assert_ne!(methods[0].id, methods[1].id);
    let contains = |owner, child| {
        document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(owner)
                    && edge.object == RelationEndpoint::Entity(child)
            })
            .count()
    };
    let assert_declares = |owner, child: &rootlight_ir::EntityRecord| {
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Declares
                    && edge.subject == RelationEndpoint::Entity(owner)
                    && edge.object == RelationEndpoint::Entity(child.id)
            })
            .collect::<Vec<_>>();
        let [edge] = edges.as_slice() else {
            panic!(
                "one declaration edge for {}: {edges:?}",
                child.canonical_name
            );
        };
        assert_eq!(edge.provenance, child.provenance);
        assert_eq!(edge.evidence.source, child.evidence.source);
    };
    for (signature, has_type_parameter) in [
        ("count<T>(input: T): T", true),
        ("count(input: number): number", false),
    ] {
        let offset = u64::try_from(SOURCE.find(signature).unwrap()).unwrap();
        let method = methods
            .iter()
            .copied()
            .find(|method| method.evidence.source.as_ref().unwrap().span().start_byte() == offset)
            .unwrap();
        assert_eq!(method.container, Some(ContainerRef::Entity(shape.id)));
        assert_eq!(contains(shape.id, method.id), 1);
        assert_declares(shape.id, method);
        let definition = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span().start_byte() == offset
                    && site.source.span().end_byte() == offset + 5
                    && site.role == OccurrenceRole::Definition
            })
            .collect::<Vec<_>>();
        assert_eq!(definition.len(), 1);
        assert_eq!(
            definition[0].target,
            OccurrenceTarget::Resolved { symbol: method.id }
        );
        assert_eq!(definition[0].enclosing, Some(shape.id));
        let parameter = document
            .entities
            .iter()
            .find(|parameter| {
                parameter.kind == EntityKind::Parameter
                    && parameter.canonical_name == "input"
                    && parameter.container == Some(ContainerRef::Entity(method.id))
            })
            .unwrap();
        assert_eq!(contains(method.id, parameter.id), 1);
        assert_declares(method.id, parameter);
        let type_parameters = document
            .entities
            .iter()
            .filter(|parameter| {
                parameter.kind == EntityKind::TypeParameter
                    && parameter.container == Some(ContainerRef::Entity(method.id))
            })
            .collect::<Vec<_>>();
        assert_eq!(type_parameters.len(), usize::from(has_type_parameter));
        for parameter in type_parameters {
            assert_eq!(parameter.canonical_name, "T");
            assert_eq!(contains(method.id, parameter.id), 1);
            assert_declares(method.id, parameter);
            assert!(document.occurrences.iter().any(|site| {
                site.role == OccurrenceRole::TypeUse && site.enclosing == Some(method.id)
            }));
        }
    }
    let named_interface = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Interface && entity.canonical_name == "Carrier")
        .unwrap();
    let direct = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "direct")
        .unwrap();
    assert_eq!(
        direct.container,
        Some(ContainerRef::Entity(named_interface.id))
    );

    let literal = "{ nested(inner: number): void }";
    let signature = "nested(inner: number): void";
    let extent = at(literal, literal);
    let owner = exact_entity(EntityKind::Struct, "<type-literal>", extent.clone());
    let method = exact_entity(EntityKind::Method, "nested", at(signature, signature));
    let parameter = exact_entity(EntityKind::Parameter, "inner", at(signature, "inner"));
    assert!(owner.flags.contains(&EntityFlag::Synthetic));
    assert_eq!(method.container, Some(ContainerRef::Entity(owner.id)));
    assert_eq!(parameter.container, Some(ContainerRef::Entity(method.id)));
    assert_eq!(contains(owner.id, method.id), 1);
    assert_eq!(contains(method.id, parameter.id), 1);
    assert_declares(owner.id, method);
    assert_declares(method.id, parameter);
    assert_eq!(method.provenance, owner.provenance);
    assert_eq!(parameter.provenance, method.provenance);
    assert_eq!(BTreeSet::from([owner.id, method.id, parameter.id]).len(), 3);

    for (entity, enclosing, span) in [
        (owner, None, extent),
        (method, Some(owner.id), at(signature, "nested")),
        (parameter, Some(method.id), at(signature, "inner")),
    ] {
        let sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition && source_range(&site.source) == span
            })
            .collect::<Vec<_>>();
        let [site] = sites.as_slice() else {
            panic!("one native Definition at {span:?}: {sites:?}");
        };
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: entity.id }
        );
        assert_eq!(site.enclosing, enclosing);
        assert_eq!(site.provenance, entity.provenance);
        assert_eq!(site.source.content_hash(), source_hash);
        assert_eq!(site.evidence.source, entity.evidence.source);
    }
}

#[test]
fn computed_interface_fields_keep_their_project_owner() {
    const SOURCE: &str = concat!(
        "declare const Token: unique symbol;\n",
        "export interface Owner {\n",
        "  [Token]: true;\n",
        "  readonly [Symbol.iterator]?: () => unknown;\n",
        "}\n",
    );
    let source = durable_test_tempdir();
    fs::write(source.path().join("owner.ts"), SOURCE).unwrap();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        super::typescript_computed_methods::source_project(),
        &deadline(),
    )
    .unwrap();
    let result = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(result.generation)
        .unwrap();
    let document = snapshot.document();
    let owners = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Interface && entity.canonical_name == "Owner")
        .collect::<Vec<_>>();
    let [owner] = owners.as_slice() else {
        panic!("expected one written Interface: {owners:?}");
    };
    assert_eq!(owner.tier, rootlight_ir::AnalysisTier::TierB);
    for name in ["[Token]", "[Symbol.iterator]"] {
        let fields = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.display_name == name)
            .collect::<Vec<_>>();
        let [field] = fields.as_slice() else {
            panic!("expected one written Field at {name}: {fields:?}");
        };
        assert_eq!(field.container, Some(ContainerRef::Entity(owner.id)));
        let start = u64::try_from(SOURCE.find(name).unwrap()).unwrap();
        let end = start + u64::try_from(name.len()).unwrap();
        let definitions = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .collect::<Vec<_>>();
        let [definition] = definitions.as_slice() else {
            panic!("expected one written Definition at {name}: {definitions:?}");
        };
        assert_eq!(
            definition.target,
            OccurrenceTarget::Resolved { symbol: field.id }
        );
        assert_eq!(definition.enclosing, Some(owner.id));
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(owner.id)
                        && edge.object == RelationEndpoint::Entity(field.id)
                })
                .count(),
            1
        );
    }
}

#[test]
fn named_type_methods_record_their_written_project_owner() {
    const SOURCE: &str = "export interface Carrier { direct(input: string): number }\nexport type Alternate = { direct(value: number): void };\n";
    let source = durable_test_tempdir();
    fs::write(source.path().join("carrier.ts"), SOURCE).unwrap();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            2,
            paths.state_dir(),
            super::typescript_computed_methods::source_project(),
            &deadline(),
        )
        .unwrap()
    };
    let mut service = open();
    let generation = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap()
        .generation;
    drop(service);
    let reopened = open();
    let snapshot = reopened.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    for (owner_name, kind, signature) in [
        (
            "Carrier",
            EntityKind::Interface,
            "direct(input: string): number",
        ),
        (
            "Alternate",
            EntityKind::TypeAlias,
            "direct(value: number): void",
        ),
    ] {
        let owner = document
            .entities
            .iter()
            .find(|entity| entity.kind == kind && entity.canonical_name == owner_name)
            .unwrap();
        let start = u64::try_from(SOURCE.find(signature).unwrap()).unwrap();
        let end = start + u64::try_from(signature.len()).unwrap();
        let matches = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Method
                    && entity.canonical_name == "direct"
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        source.span().start_byte() == start && source.span().end_byte() == end
                    })
            })
            .collect::<Vec<_>>();
        let [method] = matches.as_slice() else {
            panic!("one written Method on {owner_name}: {matches:?}")
        };
        assert_eq!(method.tier, rootlight_ir::AnalysisTier::TierB);
        assert_eq!(method.container, Some(ContainerRef::Entity(owner.id)));
        let sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 6
            })
            .collect::<Vec<_>>();
        let [definition] = sites.as_slice() else {
            panic!("one written Method Definition on {owner_name}: {sites:?}")
        };
        assert_eq!(
            definition.target,
            OccurrenceTarget::Resolved { symbol: method.id }
        );
        assert_eq!(definition.enclosing, Some(owner.id));
        for predicate in [RelationPredicate::Contains, RelationPredicate::Declares] {
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| edge.predicate == predicate
                        && edge.subject == RelationEndpoint::Entity(owner.id)
                        && edge.object == RelationEndpoint::Entity(method.id))
                    .count(),
                1,
                "{owner_name} {predicate:?}"
            );
        }
    }
}

#[test]
fn type_alias_union_members_keep_their_written_branch_in_deep_indexing() {
    const ORIGINAL: &str = "export type Result = { kind: 'ok'; item: number } | { kind: 'error'; item: string };\n\
                            export type Simple = { item: boolean };\n";
    let source = durable_test_tempdir();
    let file = source.path().join("result.ts");
    fs::write(&file, ORIGINAL).unwrap();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &deadline()).unwrap();
    let observe = |service: &FirstSliceService, generation, text: &str, second: &str| {
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let exact = |kind, name: &str, spelling: &str| {
            let mut written = text.match_indices(spelling);
            let (offset, _) = written.next().unwrap();
            assert!(written.next().is_none());
            let start = u64::try_from(offset).unwrap();
            let end = start + u64::try_from(spelling.len()).unwrap();
            let matches = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == kind
                        && entity.canonical_name == name
                        && entity.evidence.source.as_ref().is_some_and(|source| {
                            source.span().start_byte() == start && source.span().end_byte() == end
                        })
                })
                .collect::<Vec<_>>();
            let [entity] = matches.as_slice() else {
                panic!("missing or duplicate {kind:?} {name} at {start}..{end}: {matches:?}");
            };
            (*entity, start)
        };
        let mut branch_ids = BTreeSet::new();
        let mut member_ids = BTreeSet::new();
        for (branch, item) in [
            ("{ kind: 'ok'; item: number }", "item: number"),
            (second, "item: string"),
        ] {
            let (owner, _) = exact(EntityKind::Struct, "<type-literal>", branch);
            let (member, item_start) = exact(EntityKind::Field, "item", item);
            assert!(branch_ids.insert(owner.id));
            assert!(member_ids.insert(member.id));
            assert_eq!(member.container, Some(ContainerRef::Entity(owner.id)));
            let definitions = document
                .occurrences
                .iter()
                .filter(|definition| {
                    definition.role == OccurrenceRole::Definition
                        && definition.source.span().start_byte() == item_start
                        && definition.source.span().end_byte() == item_start + 4
                })
                .collect::<Vec<_>>();
            let [definition] = definitions.as_slice() else {
                panic!("missing or duplicate item definition at {item_start}");
            };
            assert_eq!(
                definition.target,
                OccurrenceTarget::Resolved { symbol: member.id }
            );
            assert_eq!(definition.enclosing, Some(owner.id));
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|relation| {
                        relation.predicate == RelationPredicate::Contains
                            && relation.object == RelationEndpoint::Entity(member.id)
                    })
                    .map(|relation| (&relation.subject, &relation.evidence.source))
                    .collect::<Vec<_>>(),
                vec![(&RelationEndpoint::Entity(owner.id), &member.evidence.source)]
            );
        }
        let (simple, _) = exact(EntityKind::Field, "item", "item: boolean");
        let Some(ContainerRef::Entity(simple_owner)) = simple.container else {
            panic!("expected a named alias owner");
        };
        assert!(document.entities.iter().any(|entity| {
            entity.id == simple_owner
                && entity.kind == EntityKind::TypeAlias
                && entity.canonical_name == "Simple"
        }));
    };
    let index = |service: &mut FirstSliceService| {
        service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
    };
    let original = index(&mut service);
    observe(
        &service,
        original.generation,
        ORIGINAL,
        "{ kind: 'error'; item: string }",
    );
    assert_eq!(index(&mut service).generation, original.generation);
    let edited = ORIGINAL.replace("'error'", "'missing'");
    fs::write(&file, &edited).unwrap();
    let changed = index(&mut service);
    assert_ne!(changed.generation, original.generation);
    observe(
        &service,
        changed.generation,
        &edited,
        "{ kind: 'missing'; item: string }",
    );
    fs::write(&file, ORIGINAL).unwrap();
    let restored = index(&mut service);
    observe(
        &service,
        restored.generation,
        ORIGINAL,
        "{ kind: 'error'; item: string }",
    );
    assert_eq!(index(&mut service).generation, restored.generation);
}
