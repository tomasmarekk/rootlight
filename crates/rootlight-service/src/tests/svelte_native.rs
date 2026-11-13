//! Svelte policy changes invalidate real retained source and binding artifacts.
//! Counterfactual predecessor hashes isolate one input, not an old binary's support.

use super::*;

fn svelte_preceding_parser_405() -> ContentHash {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/405",
        grammar.as_bytes(),
    ])
    .unwrap()
}

#[test]
fn svelte_native_frames_invalidate_preceding_analyzer_discovery_and_disposition_inputs() {
    let parser = first_slice_parser_provider_hash().unwrap();
    for (parser, discovery, disposition) in [
        (
            svelte_preceding_parser_405(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
        ),
        (
            parser,
            b"1.116".as_slice(),
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
        ),
        (
            parser,
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            b"rootlight.first-slice.language-disposition/24".as_slice(),
        ),
    ] {
        let preceding = hash_static_components(&[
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
        assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    }
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/427"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn svelte_preceding_analyzer_rebuilds_cached_source_and_binding_artifacts() {
    let root = durable_test_tempdir();
    let bytes = b"<script lang='ts'>export let title = 'card'; function render(value: string) { return value; }</script><Panel title={title} /><style>.card { color: red; }</style>";
    fs::write(root.path().join("Panel.svelte"), bytes).unwrap();
    let text = std::str::from_utf8(bytes).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(root.path(), &cancellation)
        .unwrap();
    assert_eq!(receipt.indexed_files, 1);
    let (file, source) =
        {
            let lease = service
                .generation_lease(receipt.generation, &cancellation)
                .unwrap();
            let document = lease.generation().document();
            let file = document
                .files
                .iter()
                .find(|file| file.path == "Panel.svelte")
                .unwrap();
            assert_eq!(file.language, "svelte");
            assert_eq!(file.content_hash, content_hash(bytes));
            let source = file.evidence.source.clone().unwrap();
            assert_eq!(source.span().start_byte(), 0);
            assert_eq!(source.span().end_byte(), bytes.len() as u64);
            for (name, language, kind) in [
                ("Panel", "svelte", EntityKind::MarkupElement),
                ("title", "typescript", EntityKind::Variable),
                ("render", "typescript", EntityKind::Function),
                ("value", "typescript", EntityKind::Parameter),
                (".card", "css", EntityKind::StyleRule),
            ] {
                let entities: Vec<_> = document
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.language == language
                            && entity.kind == kind
                            && entity.canonical_name == name
                            && entity.evidence.source.as_ref().is_some_and(|source| {
                                source.span().file() == file.id
                                    && source.content_hash() == content_hash(bytes)
                            })
                    })
                    .collect();
                assert_eq!(entities.len(), 1, "{language} {name}");
                let symbol = entities[0].id;
                let definitions: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.file == file.id
                            && site.role == OccurrenceRole::Definition
                            && site.target == OccurrenceTarget::Resolved { symbol }
                    })
                    .collect();
                assert_eq!(definitions.len(), 1, "{language} {name}");
                let definition = definitions[0];
                let span = definition.source.span();
                assert_eq!(
                    &bytes[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()],
                    name.as_bytes()
                );
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                assert_eq!(definition.source.content_hash(), content_hash(bytes));
            }
            let used = text.find("return value").unwrap() + "return ".len();
            let references: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.syntax_kind.starts_with("typescript.")
                        && site.source.span().start_byte() == used as u64
                        && site.source.span().end_byte() == (used + "value".len()) as u64
                })
                .collect();
            assert_eq!(
                references.len(),
                1,
                "the child Reference retains exact source; no target claim is added here"
            );
            assert_eq!(references[0].syntactic_text_hash, content_hash(b"value"));
            assert_eq!(references[0].source.content_hash(), content_hash(bytes));
            assert!(!document.occurrences.iter().any(
                |site| site.syntax_kind.starts_with("svelte.")
                    && matches!(
                        site.role,
                        OccurrenceRole::Reference | OccurrenceRole::CallSite
                    )
            ));
            assert!(
                document.skipped_regions.iter().any(|gap| gap.detail
                    == "svelte-template-expression-and-lexical-binding-unavailable")
            );
            assert!(
                document
                    .relations
                    .iter()
                    .all(|edge| edge.predicate != RelationPredicate::Calls)
            );
            (file.id, source)
        };
    // The lease has ended before service reads/reindexing and retained input borrows.
    let read = service
        .source_read(receipt.generation, vec![source], &cancellation)
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].bytes, bytes);
    assert_eq!(read.data.chunks[0].language, "svelte");
    assert_eq!(
        service
            .index_repository(root.path(), &cancellation)
            .unwrap(),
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
    let path = RelativePath::parse(Path::new("Panel.svelte")).unwrap();
    assert_eq!(
        current.value(InputKey::FilePath(file)),
        Some(content_hash(path.identity_bytes()))
    );
    assert_eq!(current.value(InputKey::FileParserRoute(file)), None);
    assert_eq!(
        current.value(adapter_key),
        Some(first_slice_parser_provider_hash().unwrap())
    );
    let keys = incremental_input_keys(current, current, &cancellation).unwrap();
    let passes = first_slice_passes().unwrap();
    let (nodes, edges) = first_slice_dependency_parts(
        receipt.repository,
        &BTreeSet::from([file]),
        &keys,
        &passes,
        &cancellation,
    )
    .unwrap();
    let graph_limits = GraphLimits::new(5, nodes.len(), edges.len()).unwrap();
    let registry =
        DependencyRegistry::new(passes.declarations().unwrap(), graph_limits, &cancellation)
            .unwrap();
    verify_first_slice_observations(&registry, &passes).unwrap();
    let graph = DependencyGraph::new(nodes, edges, &registry, graph_limits, &cancellation).unwrap();
    let summary = |inputs: InputSnapshot| {
        let artifacts =
            parent_artifact_summaries(&inputs, Some(retained), limits, &cancellation).unwrap();
        assert_eq!(artifacts.len(), 1);
        GenerationSummary::new(inputs, artifacts, limits, &cancellation).unwrap()
    };
    let unchanged = summary(current.clone());
    let reuse = plan_invalidation(&unchanged, current, &graph, limits, &cancellation).unwrap();
    assert!(reuse.changes().changes().is_empty());
    assert_eq!(reuse.invalidated_nodes().count(), 0);
    assert_eq!(reuse.artifact_decisions().len(), 1);
    assert_eq!(
        reuse.artifact_decisions()[0].kind(),
        ArtifactDecisionKind::Reuse
    );
    // Real current output is reused only for the control. The counterfactual
    // 405 fingerprint changes no source, path, grammar or resolver input and
    // does not claim that an old executable supported Svelte or these bindings.
    let preceding = InputSnapshot::new(
        current.iter().map(|input| {
            if input.key() == adapter_key {
                InputFingerprint::new(adapter_key, svelte_preceding_parser_405())
            } else {
                input
            }
        }),
        limits,
        &cancellation,
    )
    .unwrap();
    for input in current.iter().filter(|input| input.key() != adapter_key) {
        assert_eq!(preceding.value(input.key()), Some(input.value()));
    }
    assert_eq!(preceding.value(grammar_key), Some(grammar));
    assert_eq!(
        preceding.value(InputKey::FilePath(file)),
        Some(content_hash(path.identity_bytes()))
    );
    assert_eq!(preceding.value(InputKey::FileParserRoute(file)), None);
    assert_eq!(
        preceding.value(InputKey::FileContent(file)),
        Some(content_hash(bytes))
    );
    let previous = summary(preceding);
    let plan = plan_invalidation(&previous, current, &graph, limits, &cancellation).unwrap();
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
