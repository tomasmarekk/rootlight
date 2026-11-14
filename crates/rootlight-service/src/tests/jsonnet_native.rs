//! Real Jsonnet source artifacts are reused under unchanged inputs and rebuilt
//! when a counterfactual predecessor changes only the analyzer fingerprint.

use super::*;

fn jsonnet_preceding_parser_407() -> ContentHash {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/407",
        grammar.as_bytes(),
    ])
    .unwrap()
}

#[test]
fn jsonnet_policy_invalidates_preceding_analyzer_discovery_and_disposition_inputs() {
    let parser = first_slice_parser_provider_hash().unwrap();
    for (parser, discovery, disposition) in [
        (
            jsonnet_preceding_parser_407(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
        ),
        (
            parser,
            b"1.118".as_slice(),
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
        ),
        (
            parser,
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            b"rootlight.first-slice.language-disposition/26".as_slice(),
        ),
    ] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            parser.as_bytes(),
            discovery,
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            RESOLVER_BINARY_SEED,
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            disposition,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/437"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn both_jsonnet_suffixes_preserve_source_exact_bindings_without_call_authority() {
    let source =
        b"local BASE = 1_000; local choose(value) = local selected = value; selected; choose(BASE)";
    for path in ["sample.jsonnet", "sample.libsonnet"] {
        assert_eq!(source_language_from_path(path), Some("jsonnet"));
        let root = durable_test_tempdir();
        fs::write(root.path().join(path), source).unwrap();
        let mut service = FirstSliceService::new(2).unwrap();
        let receipt = service
            .index_repository(root.path(), &Cancellation::new())
            .unwrap();
        assert_eq!(receipt.indexed_files, 1);
        let lease = service
            .generation_lease(receipt.generation, &Cancellation::new())
            .unwrap();
        let document = lease.generation().document();
        assert_eq!(document.files.len(), 1);
        assert_eq!(document.files[0].language, "jsonnet");
        for (name, kind) in [
            ("BASE", EntityKind::Variable),
            ("choose", EntityKind::Function),
            ("value", EntityKind::Parameter),
            ("selected", EntityKind::Variable),
        ] {
            let entities: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == "jsonnet"
                        && entity.kind == kind
                        && entity.canonical_name == name
                })
                .collect();
            assert_eq!(entities.len(), 1, "{path}: {name}");
            let symbol = entities[0].id;
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.target == OccurrenceTarget::Resolved { symbol }
                })
                .collect();
            assert_eq!(definitions.len(), 1);
            let span = definitions[0].source.span();
            assert_eq!(
                &source[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
                name.as_bytes()
            );
            assert_eq!(definitions[0].source.content_hash(), content_hash(source));
            assert_eq!(
                definitions[0].syntactic_text_hash,
                content_hash(name.as_bytes())
            );
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Reference
                        && site.target == OccurrenceTarget::Resolved { symbol })
                    .count(),
                1
            );
        }
        assert!(
            document
                .relations
                .iter()
                .all(|edge| edge.predicate != RelationPredicate::Calls)
        );
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail.contains("jsonnet-written-binders"))
        );
    }
}

#[test]
fn jsonnet_counterfactual_analyzer_change_rebuilds_real_cached_source_and_bindings() {
    let root = durable_test_tempdir();
    let bytes =
        b"local BASE = 1; local choose(value) = local selected = value; selected; choose(BASE)";
    fs::write(root.path().join("sample.libsonnet"), bytes).unwrap();
    let cancel = Cancellation::new();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service.index_repository(root.path(), &cancel).unwrap();
    let (file, source) = {
        let lease = service
            .generation_lease(receipt.generation, &cancel)
            .unwrap();
        let document = lease.generation().document();
        assert_eq!(document.files.len(), 1);
        let file = &document.files[0];
        assert_eq!(file.language, "jsonnet");
        assert_eq!(file.content_hash, content_hash(bytes));
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .count(),
            4
        );
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference
                    && matches!(site.target, OccurrenceTarget::Resolved { .. }))
                .count(),
            4
        );
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::RefersTo)
                .count(),
            4
        );
        assert!(
            document
                .relations
                .iter()
                .all(|edge| edge.predicate != RelationPredicate::Calls)
        );
        (file.id, file.evidence.source.clone().unwrap())
    };
    let read = service
        .source_read(receipt.generation, vec![source], &cancel)
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].bytes, bytes);
    assert_eq!(read.data.chunks[0].language, "jsonnet");
    assert_eq!(
        service.index_repository(root.path(), &cancel).unwrap(),
        receipt
    );
    let current = service.incremental_inputs.get(&receipt.generation).unwrap();
    let retained = service
        .structural_artifacts
        .generation(receipt.generation)
        .unwrap();
    assert_eq!(retained.len(), 1);
    assert!(
        retained
            .iter()
            .any(|(retained_file, _)| *retained_file == file)
    );
    let limits = PlanningLimits::default();
    let provider = derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id();
    let adapter_key = InputKey::AdapterVersion(provider);
    let grammar_key = InputKey::GrammarVersion(
        derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
    );
    let grammar = first_slice_grammar_revision_hash().unwrap();
    assert_eq!(current.value(grammar_key), Some(grammar));
    assert_eq!(
        current.value(InputKey::FileContent(file)),
        Some(content_hash(bytes))
    );
    // Direct filename routing is bound by the mandatory file path input.
    // Shared-suffix evidence alone adds a separate parser route fingerprint.
    let path = RelativePath::parse(Path::new("sample.libsonnet")).unwrap();
    assert_eq!(
        current.value(InputKey::FilePath(file)),
        Some(content_hash(path.identity_bytes()))
    );
    assert_eq!(current.value(InputKey::FileParserRoute(file)), None);
    assert_eq!(
        current.value(adapter_key),
        Some(first_slice_parser_provider_hash().unwrap())
    );
    let keys = incremental_input_keys(current, current, &cancel).unwrap();
    let passes = first_slice_passes().unwrap();
    let (nodes, edges) = first_slice_dependency_parts(
        receipt.repository,
        &BTreeSet::from([file]),
        &keys,
        &passes,
        &cancel,
    )
    .unwrap();
    let graph_limits = GraphLimits::new(5, nodes.len(), edges.len()).unwrap();
    let registry =
        DependencyRegistry::new(passes.declarations().unwrap(), graph_limits, &cancel).unwrap();
    verify_first_slice_observations(&registry, &passes).unwrap();
    let graph = DependencyGraph::new(nodes, edges, &registry, graph_limits, &cancel).unwrap();
    let summary = |inputs: InputSnapshot| {
        let artifacts =
            parent_artifact_summaries(&inputs, Some(retained), limits, &cancel).unwrap();
        assert_eq!(artifacts.len(), 1);
        GenerationSummary::new(inputs, artifacts, limits, &cancel).unwrap()
    };
    let unchanged = summary(current.clone());
    let reuse = plan_invalidation(&unchanged, current, &graph, limits, &cancel).unwrap();
    assert!(reuse.changes().changes().is_empty());
    assert_eq!(reuse.invalidated_nodes().count(), 0);
    assert_eq!(reuse.artifact_decisions().len(), 1);
    assert_eq!(
        reuse.artifact_decisions()[0].kind(),
        ArtifactDecisionKind::Reuse
    );
    // All artifact bytes are current. This isolates one preceding input and
    // makes no assertion about a historical executable's Jsonnet support.
    let previous = InputSnapshot::new(
        current.iter().map(|input| {
            if input.key() == adapter_key {
                InputFingerprint::new(adapter_key, jsonnet_preceding_parser_407())
            } else {
                input
            }
        }),
        limits,
        &cancel,
    )
    .unwrap();
    for input in current.iter().filter(|input| input.key() != adapter_key) {
        assert_eq!(previous.value(input.key()), Some(input.value()));
    }
    assert_eq!(
        previous.value(InputKey::FilePath(file)),
        Some(content_hash(path.identity_bytes()))
    );
    assert_eq!(previous.value(InputKey::FileParserRoute(file)), None);
    let previous = summary(previous);
    let plan = plan_invalidation(&previous, current, &graph, limits, &cancel).unwrap();
    assert_eq!(
        plan.changes()
            .changes()
            .iter()
            .map(|change| change.key())
            .collect::<Vec<_>>(),
        vec![adapter_key]
    );
    assert!(plan.fallback().is_none());
    assert_eq!(plan.artifact_decisions().len(), 1);
    assert_eq!(
        plan.artifact_decisions()[0].artifact(),
        parser_artifact_id(file)
    );
    assert_eq!(
        plan.artifact_decisions()[0].kind(),
        ArtifactDecisionKind::Rebuild
    );
    assert!(
        plan.invalidated_nodes()
            .any(|node| node == FactNode::new(file_analysis_unit(file), FactDomain::Syntax))
    );
    for domain in local_semantic_domains().iter() {
        assert!(
            plan.invalidated_nodes()
                .any(|node| node == FactNode::new(file_analysis_unit(file), domain)),
            "{domain:?}"
        );
    }
}
