//! Semantic provider changes must invalidate caches even with the same grammar.
//! Predecessor recipes hold every other input fixed so grammar or discovery
//! changes cannot conceal a missing analyzer, resolver or project identity bump.

use super::*;

#[test]
fn typescript_configured_imports_invalidate_preceding_resolver_without_parser_churn() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        ANALYZER_BINARY_SEED,
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(parser, first_slice_parser_provider_hash().unwrap());
    let previous = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        b"rootlight.first-slice.resolve/165",
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        language_disposition_provider_seed(),
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
        html_script_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(previous, first_slice_provider_set_hash().unwrap());
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/255");
}

#[test]
fn typescript_module_imports_invalidate_preceding_analyzer_and_resolver() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let parser_recipe = |analyzer: &[u8]| {
        hash_static_components(&[
            PARSER_PROVIDER_SET_SEED,
            TREE_SITTER_ADAPTER_VERSION.as_bytes(),
            TREE_SITTER_RUNTIME_VERSION.as_bytes(),
            analyzer,
            grammar.as_bytes(),
        ])
        .unwrap()
    };
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(parser_recipe(ANALYZER_BINARY_SEED), parser);
    assert_ne!(
        parser_recipe(b"rootlight.first-slice.treesitter-structural/408"),
        parser
    );
    let provider_recipe =
        |resolver: &[u8], value_bindings: Option<&[u8]>, argument_owners: Option<&[u8]>| {
            let mut components = vec![
                PROVIDER_SET_SEED,
                parser.as_bytes(),
                DISCOVERY_MANIFEST_VERSION.as_bytes(),
                RESOLVER_PROVIDER_VERSION.as_bytes(),
                resolver,
                SEARCH_REVISION_SEED,
                INCREMENTAL_SCHEMA_VERSION.as_bytes(),
                DERIVED_PLAN_REVISION_SEED,
                language_disposition_provider_seed(),
                SOURCE_FILE_FALLBACK_PROVIDER_SEED,
                container_sources::REVISION,
                commonjs_sources::REVISION,
                html_script_sources::REVISION,
                typescript_star_exports::REVISION,
            ];
            components.extend(value_bindings);
            components.extend(argument_owners);
            hash_static_components(&components).unwrap()
        };
    let current = first_slice_provider_set_hash().unwrap();
    let value_bindings = Some(typescript_value_bindings::REVISION);
    let argument_owners = Some(ecmascript_argument_calls::REVISION);
    assert_eq!(
        provider_recipe(RESOLVER_BINARY_SEED, value_bindings, argument_owners),
        current
    );
    assert_ne!(
        provider_recipe(RESOLVER_BINARY_SEED, None, argument_owners),
        current
    );
    assert_ne!(
        provider_recipe(RESOLVER_BINARY_SEED, value_bindings, None),
        current
    );
    assert_ne!(
        provider_recipe(
            b"rootlight.first-slice.resolve/164",
            value_bindings,
            argument_owners,
        ),
        current
    );
}

#[test]
fn markdown_profile_attribution_and_data_gaps_invalidate_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/402",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn q_source_definitions_and_formal_reads_invalidate_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/401",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn q_routes_invalidate_preceding_discovery_and_disposition() {
    let parser = first_slice_parser_provider_hash().unwrap();
    for (discovery, disposition) in [
        (b"1.113".as_slice(), LANGUAGE_DISPOSITION_PROVIDER_SEED),
        (
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            b"rootlight.first-slice.language-disposition/21".as_slice(),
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
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn hack_source_definitions_invalidate_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/400",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn hack_routes_invalidate_preceding_discovery_and_disposition() {
    let parser = first_slice_parser_provider_hash().unwrap();
    for (discovery, disposition) in [
        (b"1.112".as_slice(), LANGUAGE_DISPOSITION_PROVIDER_SEED),
        (
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            b"rootlight.first-slice.language-disposition/20".as_slice(),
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
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn python_module_binding_scopes_invalidate_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/399",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn actionscript_source_definitions_invalidate_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/398",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn actionscript_routes_invalidate_preceding_discovery_and_disposition() {
    let parser = first_slice_parser_provider_hash().unwrap();
    for (discovery, disposition) in [
        (b"1.111".as_slice(), LANGUAGE_DISPOSITION_PROVIDER_SEED),
        (
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            b"rootlight.first-slice.language-disposition/19".as_slice(),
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
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn source_filename_routes_invalidate_preceding_discovery_and_disposition() {
    // Hold the current parser fixed so its upgrade cannot hide stale routing identity.
    let parser = first_slice_parser_provider_hash().unwrap();
    for (discovery, disposition) in [
        (b"1.110".as_slice(), LANGUAGE_DISPOSITION_PROVIDER_SEED),
        (
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            b"rootlight.first-slice.language-disposition/18".as_slice(),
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
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn python_conditional_module_definitions_invalidate_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/397",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn common_lisp_written_calls_invalidate_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/396",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn cpp_ordinary_prototypes_invalidate_the_immediate_predecessor_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/391",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn kotlin_package_names_invalidate_the_immediate_predecessor_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/390",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn kotlin_package_default_route_retains_one_exact_qualified_definition() {
    let raw = b"package com.facebook.react.model\nclass Model\n";
    let repository = durable_test_tempdir();
    fs::write(repository.path().join("Source.kt"), raw).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(repository.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let doc = snapshot.document();
    assert_eq!(doc.files.len(), 1);
    let file = &doc.files[0];
    assert_eq!(file.language, "kotlin");
    assert_eq!(file.content_hash, content_hash(raw));
    let packages: Vec<_> = doc
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Module && entity.canonical_name == "com.facebook.react.model"
        })
        .collect();
    assert_eq!(packages.len(), 1);
    let sites: Vec<_> = doc
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target
                    == OccurrenceTarget::Resolved {
                        symbol: packages[0].id,
                    }
        })
        .collect();
    assert_eq!(sites.len(), 1);
    let source = &sites[0].source;
    assert_eq!(
        (source.span().start_byte(), source.span().end_byte()),
        (8, 32)
    );
    assert_eq!(source.span().file(), file.id);
    assert_eq!(source.repository(), receipt.repository);
    assert_eq!(source.generation(), receipt.generation);
    assert_eq!(source.content_hash(), file.content_hash);
    assert_eq!(
        sites[0].syntactic_text_hash,
        content_hash(b"com.facebook.react.model")
    );
    assert!(!doc.entities.iter().any(|entity| matches!(
        entity.canonical_name.as_str(),
        "com" | "facebook" | "react" | "model"
    )));
    let read = service
        .source_read(
            receipt.generation,
            vec![file.evidence.source.clone().unwrap()],
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks[0].bytes, raw);
    assert_eq!(
        service
            .index_repository(repository.path(), &deadline())
            .unwrap()
            .generation,
        receipt.generation
    );
}

#[test]
fn hlsl_own_formals_invalidate_the_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/387",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn hlsl_original_formals_survive_case_edit_restore_and_cold_reopen() {
    use rootlight_ir::{OccurrenceRole, OccurrenceTarget, RelationEndpoint, RelationPredicate};

    const ORIGINAL: &[u8] =
        include_bytes!("../../../rootlight-adapter-treesitter/tests/fixtures/hlsl/random.hlsl");
    fn current(
        service: &FirstSliceService,
        receipt: &FirstSliceIndexReceipt,
        source: &[u8],
        changed_case: bool,
    ) -> Vec<SymbolId> {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        assert_eq!(document.files.len(), 1);
        let file = &document.files[0];
        assert_eq!(file.language, "hlsl");
        assert_eq!(file.content_hash, content_hash(source));
        let bytes = service
            .source_read(
                receipt.generation,
                vec![file.evidence.source.clone().unwrap()],
                &deadline(),
            )
            .unwrap();
        assert_eq!(bytes.data.chunks[0].bytes, source);
        let parameter = |name| {
            document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Parameter && entity.canonical_name == name
                })
                .unwrap()
                .id
        };
        let site = |start, end| {
            document
                .occurrences
                .iter()
                .find(|site| {
                    site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                        && site.role != OccurrenceRole::Definition
                })
                .unwrap()
        };
        let binding = site(476, 478);
        assert_eq!(binding.role, OccurrenceRole::Reference);
        if changed_case {
            assert!(matches!(
                binding.target,
                OccurrenceTarget::Unresolved { .. }
            ));
            assert!(document.skipped_regions.iter().any(|gap| gap.detail
                == "hlsl-binding-and-dispatch-target-unavailable"
                && gap.source == binding.source));
        } else {
            assert_eq!(
                binding.target,
                OccurrenceTarget::Resolved {
                    symbol: parameter("uv")
                }
            );
        }
        let read = site(628, 630);
        assert_eq!(read.role, OccurrenceRole::Read);
        assert_eq!(
            read.target,
            OccurrenceTarget::Resolved {
                symbol: parameter("p3")
            }
        );
        assert_eq!(read.generation, receipt.generation);
        assert_eq!(read.source.content_hash(), content_hash(source));
        assert!(document.relations.iter().any(|relation| relation.predicate
            == RelationPredicate::Reads
            && relation.subject == RelationEndpoint::Entity(read.enclosing.unwrap())
            && relation.object == RelationEndpoint::Entity(parameter("p3"))
            && relation.evidence.source.as_ref() == Some(&read.source)));
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "hlsl-preprocessor-selection-unavailable")
        );
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "hlsl-body-binding-and-call-analysis-unavailable")
        );
        document.entities.iter().map(|entity| entity.id).collect()
    }
    let repository = durable_test_tempdir();
    let input = repository.path().join("random.HLSL");
    fs::write(&input, ORIGINAL).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(None, 3).unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let initial = service
        .index_repository(repository.path(), &deadline())
        .unwrap();
    let identities = current(&service, &initial, ORIGINAL, false);
    assert_eq!(
        service
            .index_repository(repository.path(), &deadline())
            .unwrap()
            .generation,
        initial.generation
    );
    let mut changed = ORIGINAL.to_vec();
    changed[476..478].copy_from_slice(b"UV");
    fs::write(&input, &changed).unwrap();
    let edited = service
        .index_repository(repository.path(), &deadline())
        .unwrap();
    assert_ne!(edited.generation, initial.generation);
    assert_eq!(current(&service, &edited, &changed, true), identities);
    fs::write(&input, ORIGINAL).unwrap();
    let restored = service
        .index_repository(repository.path(), &deadline())
        .unwrap();
    assert_eq!(current(&service, &restored, ORIGINAL, false), identities);
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    assert_eq!(current(&reopened, &restored, ORIGINAL, false), identities);
    assert_eq!(
        reopened
            .index_repository(repository.path(), &deadline())
            .unwrap()
            .generation,
        restored.generation
    );
}

#[test]
fn vbnet_native_grammar_changes_invalidate_preceding_parser_digest() {
    let registry = GrammarRegistry::audited().unwrap();
    let descriptor = registry
        .descriptors()
        .iter()
        .find(|descriptor| descriptor.language().as_str() == "visual-basic-dotnet")
        .unwrap();
    let previous_source = "14c073f418cf8e0d89112459cf3aeb719d3a068c0e363b41606a43f46e1fce4c";
    let previous_parser = "4275d95f4ab7a55ce1064bae8648bdd203961b7de5de1ba02b7ae647ee58ad92";
    let previous_attribute_source =
        "60bee4d4965f34789777aae2da341fecf156e64135d98ae373c3416577fc4fab";
    let previous_attribute_parser =
        "5778ec353255c5fcc4035b10c3f02cb5456805b9c5aad0edc5493b0a98668c83";
    for (source, parser) in [
        (previous_attribute_source, descriptor.parser_sha256()),
        (
            descriptor.grammar_source_sha256(),
            previous_attribute_parser,
        ),
        (previous_attribute_source, previous_attribute_parser),
        (previous_source, descriptor.parser_sha256()),
        (descriptor.grammar_source_sha256(), previous_parser),
        (previous_source, previous_parser),
    ] {
        let preceding = hash_static_components(&[
            ANALYZER_BINARY_SEED,
            descriptor.language().as_str().as_bytes(),
            descriptor.grammar_version().as_bytes(),
            source.as_bytes(),
            parser.as_bytes(),
            descriptor
                .scanner_sha256()
                .unwrap_or("no-scanner")
                .as_bytes(),
        ])
        .unwrap();
        assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding);
    }
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn vbnet_external_declarations_invalidate_the_preceding_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/386",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn vbnet_native_declarations_invalidate_the_immediate_predecessor_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/384",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn vbnet_default_admission_invalidates_preceding_discovery_with_current_parser() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.104",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
}

#[test]
fn vbnet_authored_names_invalidate_the_preceding_folded_name_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/385",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn vbnet_canonical_language_invalidates_preceding_discovery_with_current_parser() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.105",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
}

#[test]
fn abap_implementation_locations_invalidate_the_immediate_predecessor_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/383",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn abap_class_declarations_invalidate_the_immediate_predecessor_analyzer() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/382",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn abap_default_admission_invalidates_each_immediate_predecessor_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/381",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(parser, preceding_parser);
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.103",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn gyp_literal_file_relations_invalidate_the_immediate_predecessor_resolver() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        b"rootlight.first-slice.resolve/163",
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn vento_default_admission_invalidates_each_immediate_predecessor_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/380",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(parser, preceding_parser);
    for (discovery, resolver) in [
        ("1.102", RESOLVER_BINARY_SEED),
        (
            DISCOVERY_MANIFEST_VERSION,
            b"rootlight.first-slice.resolve/162".as_slice(),
        ),
    ] {
        let preceding = hash_static_components(&[
            PROVIDER_SET_SEED,
            parser.as_bytes(),
            discovery.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            resolver,
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    }
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn gyp_literal_profile_invalidates_immediate_predecessor_analysis_and_discovery() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/379",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.101",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn c_bare_formal_returns_invalidate_preceding_analyzer_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/378",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn flat_identity_registry_invalidates_preceding_host_policy() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        b"rootlight.first-slice.providers/13",
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
}

#[test]
fn cpp_preparation_dispatch_invalidates_preceding_resolver_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        b"rootlight.first-slice.resolve/161",
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn cpp_written_include_authority_invalidates_preceding_resolver_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        b"rootlight.first-slice.resolve/160",
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn bounded_resolution_selection_invalidates_preceding_provider_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        b"rootlight.first-slice.resolve/159",
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn turtle_file_transport_gap_fix_invalidates_preceding_analyzer_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/375",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn contextual_nul_admission_invalidates_preceding_discovery_with_current_grammar() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.98",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    let registry = GrammarRegistry::audited().unwrap();
    for language in ["turtle", "trig"] {
        let descriptor = registry
            .descriptors()
            .iter()
            .find(|descriptor| descriptor.language().as_str() == language)
            .unwrap();
        assert!(descriptor.scanner_sha256().is_some());
        let preceding_native = hash_static_components(&[
            ANALYZER_BINARY_SEED,
            language.as_bytes(),
            b"0.2.0",
            b"e5b900ed1aca6b20f4f7c508d2fcba54757aa661f993843cf5eaa292dcde817e",
            b"22c25990cf8f2ff30f9832b22d8fb4ec5abb7015a52f161cc63bdb39770d6bbb",
            b"no-scanner",
        ])
        .unwrap();
        assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding_native);
    }
}

#[test]
fn xml_closing_targets_invalidate_preceding_analyzer_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/374",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn ntriples_syntax_carrier_fix_invalidates_preceding_analyzer_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/373",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
}

#[test]
fn ntriples_nul_admission_invalidates_preceding_discovery_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.97",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
}

#[test]
fn ntriples_native_statements_invalidate_preceding_provider_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/372",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(parser, preceding_parser);
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.96",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    let registry = GrammarRegistry::audited().unwrap();
    let native = registry
        .descriptors()
        .iter()
        .find(|descriptor| descriptor.language().as_str() == "ntriples")
        .unwrap();
    assert!(native.scanner_sha256().is_some());
}

#[test]
fn trig_graph_signature_capability_invalidates_preceding_analyzer_artifacts() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/371",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
}

#[test]
fn cmake_local_set_proofs_invalidate_preceding_analyzer_artifacts() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/370",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
}

#[test]
fn n3_authenticated_source_correction_invalidates_same_analyzer_parser_artifacts() {
    let registry = GrammarRegistry::audited().unwrap();
    let descriptor = registry
        .descriptors()
        .iter()
        .find(|descriptor| descriptor.language().as_str() == "n3")
        .unwrap();
    assert_eq!(descriptor.grammar_version(), "0.1.0");
    assert_eq!(
        descriptor.parser_sha256(),
        "bc6ae706653aa9f154a6c719c37baf3406c59278be59cdc1c4ffefb75ad2a1d8"
    );
    assert_eq!(
        descriptor.grammar_source_sha256(),
        "1af5b38bcf68e39511130e3603b9c2eeae1f860af0ccd70375374912dd295ff1"
    );
    let previous = hash_static_components(&[
        ANALYZER_BINARY_SEED,
        b"n3",
        b"0.1.0",
        b"075bdfbb21658eccf03a1aa13447e7d5cbb1dfbefb1422626b9546ed9b077064",
        descriptor.parser_sha256().as_bytes(),
        b"no-scanner",
    ])
    .unwrap();
    assert_ne!(grammar_binary_digest(descriptor).unwrap(), previous);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
}

#[test]
fn sparql_empty_forms_invalidate_same_analyzer_grammar_and_provider_identity() {
    let previous_source = "0de355eb91dc16a0bf83d698b718b7dd1cc4a5fc2fe389b0e4bd7acae8441645";
    let previous_parser = "b639abc5bccc6f63cd0da98df97d46b6ee614529e27a09405d0a933d68259318";
    let registry = GrammarRegistry::audited().unwrap();
    let mut previous = blake3::Hasher::new();
    hash_component(&mut previous, GRAMMAR_REVISION_SEED).unwrap();
    hash_component(&mut previous, TREE_SITTER_RUNTIME_VERSION.as_bytes()).unwrap();
    for descriptor in registry.descriptors() {
        let sparql = descriptor.language().as_str() == "sparql";
        for field in [
            descriptor.language().as_str(),
            descriptor.grammar_version(),
            if sparql {
                previous_source
            } else {
                descriptor.grammar_source_sha256()
            },
            if sparql {
                previous_parser
            } else {
                descriptor.parser_sha256()
            },
        ] {
            hash_component(&mut previous, field.as_bytes()).unwrap();
        }
        match descriptor.scanner_sha256() {
            Some(scanner) => {
                hash_component(&mut previous, b"scanner").unwrap();
                hash_component(&mut previous, scanner.as_bytes()).unwrap();
            }
            None => hash_component(&mut previous, b"no-scanner").unwrap(),
        }
        hash_component(
            &mut previous,
            &u64::try_from(descriptor.abi_version())
                .unwrap()
                .to_be_bytes(),
        )
        .unwrap();
        if sparql {
            assert_ne!(descriptor.grammar_source_sha256(), previous_source);
            assert_ne!(descriptor.parser_sha256(), previous_parser);
            let preceding = hash_static_components(&[
                ANALYZER_BINARY_SEED,
                b"sparql",
                b"0.1.0",
                previous_source.as_bytes(),
                previous_parser.as_bytes(),
                b"no-scanner",
            ])
            .unwrap();
            assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding);
        }
    }
    let previous_grammar = ContentHash::from_bytes(*previous.finalize().as_bytes());
    assert_ne!(
        first_slice_grammar_revision_hash().unwrap(),
        previous_grammar
    );
    let previous_provider = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        ANALYZER_BINARY_SEED,
        previous_grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        previous_provider
    );
    let previous = hash_static_components(&[
        PROVIDER_SET_SEED,
        previous_provider.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
}

#[test]
fn sparql_native_aliases_invalidate_previous_analyzer_resolver_and_discovery() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/366",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(parser, previous_parser);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    for (discovery, resolver) in [
        (b"1.94".as_slice(), RESOLVER_BINARY_SEED),
        (
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/158".as_slice(),
        ),
    ] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            parser.as_bytes(),
            discovery,
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            resolver,
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn objective_c_protocol_hints_invalidate_previous_discovery_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let previous = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.93",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
}

#[test]
fn n3_native_declarations_invalidate_analyzer_resolver_and_discovery_identities() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/365",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(parser, previous_parser);
    for (discovery, resolver) in [
        (
            DISCOVERY_MANIFEST_VERSION,
            b"rootlight.first-slice.resolve/157".as_slice(),
        ),
        ("1.92", RESOLVER_BINARY_SEED),
    ] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            parser.as_bytes(),
            discovery.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            resolver,
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn python_local_reads_invalidate_analyzer_and_resolver_identities() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/364",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(parser, previous_parser);
    let previous_resolver = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        b"rootlight.first-slice.resolve/156",
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous_resolver);
}

#[test]
fn python_function_locals_invalidate_analyzer_and_resolver_identities() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/363",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
    let parser = first_slice_parser_provider_hash().unwrap();
    let previous_resolver = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        b"rootlight.first-slice.resolve/155",
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous_resolver);
}

#[test]
fn turtle_native_support_invalidates_previous_analyzer_and_discovery_identities() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/362",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(parser, previous_parser);
    let previous_discovery = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.91",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous_discovery);
}

#[test]
fn bounded_native_batches_invalidate_previous_file_only_generations() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let previous = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.source-file-fallback/5",
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        b"rootlight.source-file-fallback/6"
    );
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
}

#[test]
fn bounded_xml_depth_proofs_invalidate_the_previous_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/361",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn xliff_companions_invalidate_previous_analyzer_and_discovery_identities() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/360",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(parser, previous_parser);
    let previous_discovery = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.90",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous_discovery);
}

#[test]
fn typespec_native_support_invalidates_the_previous_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/359",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn xml_encoding_admission_invalidates_the_previous_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/358",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn unversioned_pwct_models_invalidate_the_previous_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/357",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn native_analyzer_and_resolver_predecessors_invalidate_same_grammar_cache() {
    let cancellation = Cancellation::new();
    let limits = PlanningLimits::default();
    let repository = RepositoryId::from_bytes([1; 16]);
    let file = FileId::from_bytes([2; 20]);
    let provider = derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id();
    let adapter_key = InputKey::AdapterVersion(provider);
    let grammar_key = InputKey::GrammarVersion(
        derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
    );
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let handlebars_grammar = |predecessor: Option<(&str, &str)>| {
        let registry = GrammarRegistry::audited().unwrap();
        let mut hasher = blake3::Hasher::new();
        hash_component(&mut hasher, GRAMMAR_REVISION_SEED).unwrap();
        hash_component(&mut hasher, TREE_SITTER_RUNTIME_VERSION.as_bytes()).unwrap();
        for descriptor in registry.descriptors() {
            hash_component(&mut hasher, descriptor.language().as_str().as_bytes()).unwrap();
            hash_component(&mut hasher, descriptor.grammar_version().as_bytes()).unwrap();
            let old = predecessor.filter(|_| descriptor.language().as_str() == "handlebars");
            let source = old.map_or(descriptor.grammar_source_sha256(), |(source, _)| source);
            let parser = old.map_or(descriptor.parser_sha256(), |(_, parser)| parser);
            hash_component(&mut hasher, source.as_bytes()).unwrap();
            hash_component(&mut hasher, parser.as_bytes()).unwrap();
            match descriptor.scanner_sha256() {
                Some(scanner) => {
                    hash_component(&mut hasher, b"scanner").unwrap();
                    hash_component(&mut hasher, scanner.as_bytes()).unwrap();
                }
                None => hash_component(&mut hasher, b"no-scanner").unwrap(),
            }
            hash_component(
                &mut hasher,
                &u64::try_from(descriptor.abi_version())
                    .unwrap()
                    .to_be_bytes(),
            )
            .unwrap();
        }
        ContentHash::from_bytes(*hasher.finalize().as_bytes())
    };
    assert_eq!(handlebars_grammar(None), grammar);
    let predecessor_escaped_grammar = handlebars_grammar(Some((
        "73e92995115833b45caaf919f30b293c6f41c64dbb1593e3548cda983082ab79",
        "ca3c5080a4b1771bcd36738b7ec525e2af8197b5c63321e60fed8434c5e8a92a",
    )));
    assert_ne!(predecessor_escaped_grammar, grammar);
    let predecessor_escaped_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        ANALYZER_BINARY_SEED,
        predecessor_escaped_grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_parent_data_grammar = handlebars_grammar(Some((
        "66550dc98880d297b2ee7de9e90528c5ce38ed1906f703d4c9fb02d5cd2d0805",
        "e673a66615c1837468316407d2ddc9d250b3ae48371e68e8dcb2496f52118be9",
    )));
    assert_ne!(predecessor_parent_data_grammar, grammar);
    let predecessor_parent_data_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        ANALYZER_BINARY_SEED,
        predecessor_parent_data_grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_triple_block_grammar = handlebars_grammar(Some((
        "d0fc746399aaaa9476a76e8873ff2da190d23bce0d7b6880933343f8f87215a2",
        "2419bda4ca199228bc47a1ad621585578e9a98b70b7e795f678c9012a0aa05db",
    )));
    assert_ne!(predecessor_triple_block_grammar, grammar);
    let predecessor_triple_block_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        ANALYZER_BINARY_SEED,
        predecessor_triple_block_grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/294",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_const_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/330",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_cuda_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/333",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_eiffel_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/332",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_bash_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/331",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_kotlin_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/345",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_kotlin_formal_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/346",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_cpp_signature_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/349",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_javascript_formal_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/350",
        grammar.as_bytes(),
    ])
    .unwrap();
    let predecessor_handlebars_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/351",
        grammar.as_bytes(),
    ])
    .unwrap();
    let current = InputSnapshot::new(
        [
            InputFingerprint::new(
                InputKey::FileContent(file),
                content_hash(b"unchanged-content"),
            ),
            InputFingerprint::new(InputKey::FilePath(file), content_hash(b"unchanged-path")),
            InputFingerprint::new(
                InputKey::FileParserRoute(file),
                content_hash(b"unchanged-route"),
            ),
            InputFingerprint::new(grammar_key, grammar),
            InputFingerprint::new(adapter_key, first_slice_parser_provider_hash().unwrap()),
            InputFingerprint::new(
                InputKey::ResolverVersion,
                content_hash(RESOLVER_BINARY_SEED),
            ),
            InputFingerprint::new(
                InputKey::ConfigurationRevision,
                content_hash(b"unchanged-configuration"),
            ),
            InputFingerprint::new(InputKey::SearchRevision, content_hash(SEARCH_REVISION_SEED)),
        ],
        limits,
        &cancellation,
    )
    .unwrap();
    let keys = incremental_input_keys(&current, &current, &cancellation).unwrap();
    let passes = first_slice_passes().unwrap();
    let (nodes, edges) = first_slice_dependency_parts(
        repository,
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
    let artifact_id = parser_artifact_id(file);
    let summary = |inputs: InputSnapshot| {
        let artifact = ArtifactSummary::new(
            artifact_id,
            [FactNode::new(file_analysis_unit(file), FactDomain::Syntax)],
            inputs
                .iter()
                .filter(|input| parser_artifact_depends_on(input.key(), file)),
            limits,
            &cancellation,
        )
        .unwrap();
        GenerationSummary::new(inputs, [artifact], limits, &cancellation).unwrap()
    };
    let unchanged = summary(current.clone());
    let reuse = plan_invalidation(&unchanged, &current, &graph, limits, &cancellation).unwrap();
    assert!(reuse.changes().changes().is_empty());
    assert_eq!(reuse.invalidated_nodes().count(), 0);
    assert_eq!(reuse.artifact_decisions().len(), 1);
    assert_eq!(
        reuse.artifact_decisions()[0].kind(),
        ArtifactDecisionKind::Reuse
    );

    for (changed_key, predecessor, expected) in [
        (
            grammar_key,
            predecessor_triple_block_grammar,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_triple_block_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            grammar_key,
            predecessor_parent_data_grammar,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_parent_data_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            grammar_key,
            predecessor_escaped_grammar,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_escaped_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_handlebars_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_javascript_formal_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_cpp_signature_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_kotlin_formal_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_kotlin_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_cuda_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            InputKey::ResolverVersion,
            content_hash(b"rootlight.first-slice.resolve/143"),
            ArtifactDecisionKind::Reuse,
        ),
        (
            adapter_key,
            predecessor_eiffel_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            predecessor_bash_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            InputKey::ResolverVersion,
            content_hash(b"rootlight.first-slice.resolve/142"),
            ArtifactDecisionKind::Reuse,
        ),
        (
            adapter_key,
            predecessor_const_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            InputKey::ResolverVersion,
            content_hash(b"rootlight.first-slice.resolve/141"),
            ArtifactDecisionKind::Reuse,
        ),
        (
            adapter_key,
            predecessor_parser,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            InputKey::ResolverVersion,
            content_hash(b"rootlight.first-slice.resolve/125"),
            ArtifactDecisionKind::Reuse,
        ),
        (
            InputKey::ResolverVersion,
            content_hash(b"rootlight.first-slice.resolve/140"),
            ArtifactDecisionKind::Reuse,
        ),
    ] {
        let previous = InputSnapshot::new(
            current.iter().map(|input| {
                if input.key() == changed_key {
                    InputFingerprint::new(changed_key, predecessor)
                } else {
                    input
                }
            }),
            limits,
            &cancellation,
        )
        .unwrap();
        if changed_key == grammar_key {
            assert!(
                [
                    predecessor_escaped_grammar,
                    predecessor_parent_data_grammar,
                    predecessor_triple_block_grammar,
                ]
                .contains(&predecessor)
            );
            assert_eq!(
                previous.iter().find(|input| input.key() == grammar_key),
                Some(InputFingerprint::new(grammar_key, predecessor))
            );
        } else {
            assert_eq!(
                previous.iter().find(|input| input.key() == grammar_key),
                current.iter().find(|input| input.key() == grammar_key)
            );
        }
        for input in current.iter().filter(|input| input.key() != changed_key) {
            assert_eq!(
                previous.iter().find(|value| value.key() == input.key()),
                Some(input)
            );
        }
        let parent = summary(previous);
        let plan = plan_invalidation(&parent, &current, &graph, limits, &cancellation).unwrap();
        assert_eq!(
            plan.changes()
                .changes()
                .iter()
                .map(|change| change.key())
                .collect::<Vec<_>>(),
            vec![changed_key]
        );
        assert!(plan.fallback().is_none());
        assert_eq!(plan.artifact_decisions().len(), 1);
        assert_eq!(plan.artifact_decisions()[0].artifact(), artifact_id);
        assert_eq!(plan.artifact_decisions()[0].kind(), expected);
        if changed_key == adapter_key || changed_key == grammar_key {
            assert!(plan.invalidated_nodes().any(|node|
                node == FactNode::new(file_analysis_unit(file), FactDomain::Syntax)));
        } else {
            assert_eq!(
                plan.invalidated_nodes()
                    .map(|node| node.domain())
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from([
                    FactDomain::Resolution,
                    FactDomain::DerivedGraph,
                    FactDomain::Search
                ])
            );
        }
    }

    // Classification changes invalidate generation identity independently of
    // analyzer/resolver migrations, which use the current values on both sides.
    let parser = first_slice_parser_provider_hash().unwrap();
    let previous_discovery = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.64",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous_discovery);
    let prior_handlebars_discovery = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.80",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(
        first_slice_provider_set_hash().unwrap(),
        prior_handlebars_discovery
    );
}

#[test]
fn project_predecessor_cannot_reuse_deep_provider_contexts() {
    let unavailable = FirstSliceService::new(2).unwrap();
    let project_identity = content_hash(b"unchanged-project-analyzer");
    let configured = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(FailingProjectAnalyzer {
            identity: project_identity,
            error: FirstSliceProjectAnalysisError::Analysis,
            calls: Arc::new(AtomicUsize::new(0)),
        })),
    )
    .unwrap();
    let contexts: [(&FirstSliceService, &[u8]); 2] = [
        (&unavailable, b"unavailable"),
        (&configured, project_identity.as_bytes()),
    ];
    for (service, project) in contexts {
        let structural = service
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap();
        let predecessor = hash_static_components(&[
            b"rootlight.first-slice.project-provider/18",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        let current = service
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap();
        assert_ne!(current, predecessor);
        let preceding_trait_candidates = hash_static_components(&[
            b"rootlight.first-slice.project-provider/24",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        assert_ne!(current, preceding_trait_candidates);
        let preceding_package_functions = hash_static_components(&[
            b"rootlight.first-slice.project-provider/25",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        assert_ne!(current, preceding_package_functions);
        let preceding_test_imports = hash_static_components(&[
            b"rootlight.first-slice.project-provider/26",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        assert_ne!(current, preceding_test_imports);
        let preceding_php_method_proofs = hash_static_components(&[
            b"rootlight.first-slice.project-provider/27",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        assert_ne!(current, preceding_php_method_proofs);
        let preceding_php_ordinary_proofs = hash_static_components(&[
            b"rootlight.first-slice.project-provider/28",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        assert_ne!(current, preceding_php_ordinary_proofs);
        assert_ne!(current, structural);
    }
    assert_eq!(
        unavailable
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap(),
        configured
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap()
    );
    assert_ne!(
        unavailable
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap(),
        configured
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap()
    );
}

// These controls use artifacts produced by the admitted Docker and Coffee
// frontends, then change only one predecessor fingerprint with grammar fixed.

fn native296_written_sources() -> (
    TempDir,
    FirstSliceService,
    FirstSliceIndexReceipt,
    BTreeSet<FileId>,
) {
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let docker = b"FROM scratch AS written\n";
    let coffee = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/coffeescript/line.coffee"
    );
    assert_eq!(coffee.len(), 467);
    fs::write(root.path().join("Dockerfile"), docker).unwrap();
    fs::write(root.path().join("written.coffee"), coffee).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(3).unwrap();
    let receipt = service
        .index_repository(root.path(), &cancellation)
        .unwrap();
    assert_eq!(receipt.indexed_files, 2);
    let mut files = BTreeSet::new();
    {
        let lease = service
            .generation_lease(receipt.generation, &cancellation)
            .unwrap();
        let document = lease.generation().document();
        for (path, language, kind, name, bytes) in [
            (
                "Dockerfile",
                "dockerfile",
                EntityKind::BuildTarget,
                "written",
                docker.as_slice(),
            ),
            (
                "written.coffee",
                "coffeescript",
                EntityKind::Class,
                "Line",
                coffee.as_slice(),
            ),
        ] {
            let file = document
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap();
            assert_eq!(file.language, language);
            let source = file.evidence.source.as_ref().unwrap();
            assert_eq!(source.content_hash(), content_hash(bytes));
            let entities = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == kind
                        && entity.canonical_name == name
                        && entity.evidence.source.as_ref().is_some_and(|site| {
                            site.span().file() == file.id
                                && site.content_hash() == content_hash(bytes)
                        })
                })
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1, "actual native identity for {path}");
            assert!(document.occurrences.iter().any(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().file() == file.id
                    && site.source.content_hash() == content_hash(bytes)
                    && matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbol == entities[0].id)
            }));
            files.insert(file.id);
        }
    }
    assert_eq!(
        service
            .index_repository(root.path(), &cancellation)
            .unwrap(),
        receipt
    );
    let retained = service
        .structural_artifacts
        .generation(receipt.generation)
        .unwrap();
    assert_eq!(retained.len(), 2);
    assert_eq!(
        retained
            .iter()
            .map(|(file, _)| *file)
            .collect::<BTreeSet<_>>(),
        files
    );
    (root, service, receipt, files)
}

#[test]
fn native296_same_grammar_artifacts_rebuild_for_295_and_reuse_for_resolver_126() {
    let (_root, service, receipt, files) = native296_written_sources();
    let cancellation = Cancellation::new();
    let limits = PlanningLimits::default();
    let current = service.incremental_inputs.get(&receipt.generation).unwrap();
    let retained = service
        .structural_artifacts
        .generation(receipt.generation)
        .unwrap();
    let provider = derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id();
    let adapter_key = InputKey::AdapterVersion(provider);
    let grammar_key = InputKey::GrammarVersion(
        derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
    );
    let grammar = first_slice_grammar_revision_hash().unwrap();
    assert_eq!(current.value(grammar_key), Some(grammar));
    assert_eq!(
        current.value(adapter_key),
        Some(first_slice_parser_provider_hash().unwrap())
    );
    let keys = incremental_input_keys(current, current, &cancellation).unwrap();
    let passes = first_slice_passes().unwrap();
    let (nodes, edges) =
        first_slice_dependency_parts(receipt.repository, &files, &keys, &passes, &cancellation)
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
        assert_eq!(artifacts.len(), 2);
        GenerationSummary::new(inputs, artifacts, limits, &cancellation).unwrap()
    };
    let unchanged = summary(current.clone());
    let reuse = plan_invalidation(&unchanged, current, &graph, limits, &cancellation).unwrap();
    assert!(reuse.changes().changes().is_empty());
    assert_eq!(reuse.invalidated_nodes().count(), 0);
    assert_eq!(reuse.artifact_decisions().len(), 2);
    assert!(
        reuse
            .artifact_decisions()
            .iter()
            .all(|decision| decision.kind() == ArtifactDecisionKind::Reuse)
    );
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/295",
        grammar.as_bytes(),
    ])
    .unwrap();
    let host_only_353 = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/353",
        grammar.as_bytes(),
    ])
    .unwrap();
    let syntax_only_354 = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/354",
        grammar.as_bytes(),
    ])
    .unwrap();
    let before_markdown_host_certificate = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/355",
        grammar.as_bytes(),
    ])
    .unwrap();
    let before_fenced_handlebars_attribution = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/356",
        grammar.as_bytes(),
    ])
    .unwrap();
    for (changed_key, previous, expected) in [
        (adapter_key, previous_parser, ArtifactDecisionKind::Rebuild),
        (adapter_key, host_only_353, ArtifactDecisionKind::Rebuild),
        (adapter_key, syntax_only_354, ArtifactDecisionKind::Rebuild),
        (
            adapter_key,
            before_markdown_host_certificate,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            adapter_key,
            before_fenced_handlebars_attribution,
            ArtifactDecisionKind::Rebuild,
        ),
        (
            InputKey::ResolverVersion,
            content_hash(b"rootlight.first-slice.resolve/126"),
            ArtifactDecisionKind::Reuse,
        ),
    ] {
        let previous = InputSnapshot::new(
            current.iter().map(|input| {
                if input.key() == changed_key {
                    InputFingerprint::new(changed_key, previous)
                } else {
                    input
                }
            }),
            limits,
            &cancellation,
        )
        .unwrap();
        assert_eq!(previous.value(grammar_key), current.value(grammar_key));
        let parent = summary(previous);
        let plan = plan_invalidation(&parent, current, &graph, limits, &cancellation).unwrap();
        assert_eq!(
            plan.changes()
                .changes()
                .iter()
                .map(|change| change.key())
                .collect::<Vec<_>>(),
            vec![changed_key]
        );
        assert!(plan.fallback().is_none());
        assert_eq!(plan.artifact_decisions().len(), 2);
        for file in &files {
            let decision = plan
                .artifact_decisions()
                .iter()
                .find(|decision| decision.artifact() == parser_artifact_id(*file))
                .unwrap();
            assert_eq!(decision.kind(), expected);
            if changed_key == adapter_key {
                assert!(plan.invalidated_nodes().any(
                    |node| node == FactNode::new(file_analysis_unit(*file), FactDomain::Syntax)
                ));
            }
        }
        if changed_key == InputKey::ResolverVersion {
            assert_eq!(
                plan.invalidated_nodes()
                    .map(|node| node.domain())
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from([
                    FactDomain::Resolution,
                    FactDomain::DerivedGraph,
                    FactDomain::Search
                ])
            );
        }
    }
}

#[test]
fn native296_project_19_cannot_reuse_either_deep_provider_context() {
    let unavailable = FirstSliceService::new(2).unwrap();
    let identity = content_hash(b"unchanged-project-analyzer");
    let configured = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(FailingProjectAnalyzer {
            identity,
            error: FirstSliceProjectAnalysisError::Analysis,
            calls: Arc::new(AtomicUsize::new(0)),
        })),
    )
    .unwrap();
    for (service, project) in [
        (&unavailable, b"unavailable".as_slice()),
        (&configured, identity.as_bytes().as_slice()),
    ] {
        let structural = service
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap();
        let previous = hash_static_components(&[
            b"rootlight.first-slice.project-provider/19",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        let current = service
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap();
        assert_ne!(current, previous);
        assert_ne!(current, structural);
    }
    assert_eq!(
        unavailable
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap(),
        configured
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap()
    );
    assert_ne!(
        unavailable
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap(),
        configured
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap()
    );
}

#[test]
fn native296_discovery_165_cannot_reuse_written_language_generation_context() {
    let (_root, service, _receipt, _files) = native296_written_sources();
    let parser = first_slice_parser_provider_hash().unwrap();
    let previous = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.65",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    let policy = crate::aggregate_source_recovery::policy_hash(
        service.analysis_limits.ir(),
        service.generation_budget,
    )
    .unwrap();
    let previous = hash_static_components(&[previous.as_bytes(), policy.as_bytes()]).unwrap();
    assert_ne!(
        service
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap(),
        previous
    );
}

fn written_field_296_parser_hash() -> ContentHash {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/296",
        grammar.as_bytes(),
    ])
    .unwrap()
}

#[test]
fn written_calls_cannot_reuse_previous_parser_resolver_or_project_context() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/297",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous_parser);
    let previous_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        previous_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        b"rootlight.first-slice.resolve/127",
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous_provider);

    let unavailable = FirstSliceService::new(2).unwrap();
    let identity = content_hash(b"unchanged-go-project-analyzer");
    let configured = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(FailingProjectAnalyzer {
            identity,
            error: FirstSliceProjectAnalysisError::Analysis,
            calls: Arc::new(AtomicUsize::new(0)),
        })),
    )
    .unwrap();
    for (service, project) in [
        (&unavailable, b"unavailable".as_slice()),
        (&configured, identity.as_bytes().as_slice()),
    ] {
        let structural = service
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap();
        let previous = hash_static_components(&[
            b"rootlight.first-slice.project-provider/20",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        assert_ne!(
            service
                .provider_set_hash(FirstSliceIndexMode::Deep)
                .unwrap(),
            previous
        );
    }
}

#[test]
fn written_fields_same_grammar_296_requires_structural_artifact_rebuild() {
    let cancellation = Cancellation::new();
    let limits = PlanningLimits::default();
    let repository = RepositoryId::from_bytes([1; 16]);
    let file = FileId::from_bytes([2; 20]);
    let provider = derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id();
    let adapter_key = InputKey::AdapterVersion(provider);
    let grammar_key = InputKey::GrammarVersion(
        derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
    );
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let current = InputSnapshot::new(
        [
            InputFingerprint::new(
                InputKey::FileContent(file),
                content_hash(b"unchanged-written-field-source"),
            ),
            InputFingerprint::new(InputKey::FilePath(file), content_hash(b"unchanged-path")),
            InputFingerprint::new(
                InputKey::FileParserRoute(file),
                content_hash(b"unchanged-csharp-route"),
            ),
            InputFingerprint::new(grammar_key, grammar),
            InputFingerprint::new(adapter_key, first_slice_parser_provider_hash().unwrap()),
            InputFingerprint::new(
                InputKey::ResolverVersion,
                content_hash(RESOLVER_BINARY_SEED),
            ),
            InputFingerprint::new(
                InputKey::ConfigurationRevision,
                content_hash(b"unchanged-configuration"),
            ),
            InputFingerprint::new(InputKey::SearchRevision, content_hash(SEARCH_REVISION_SEED)),
        ],
        limits,
        &cancellation,
    )
    .unwrap();
    let keys = incremental_input_keys(&current, &current, &cancellation).unwrap();
    let passes = first_slice_passes().unwrap();
    let (nodes, edges) = first_slice_dependency_parts(
        repository,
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
    let artifact_id = parser_artifact_id(file);
    let summary = |inputs: InputSnapshot| {
        let artifact = ArtifactSummary::new(
            artifact_id,
            [FactNode::new(file_analysis_unit(file), FactDomain::Syntax)],
            inputs
                .iter()
                .filter(|input| parser_artifact_depends_on(input.key(), file)),
            limits,
            &cancellation,
        )
        .unwrap();
        GenerationSummary::new(inputs, [artifact], limits, &cancellation).unwrap()
    };
    let unchanged = summary(current.clone());
    let reuse = plan_invalidation(&unchanged, &current, &graph, limits, &cancellation).unwrap();
    assert!(reuse.changes().changes().is_empty());
    assert_eq!(reuse.invalidated_nodes().count(), 0);
    assert_eq!(reuse.artifact_decisions().len(), 1);
    assert_eq!(
        reuse.artifact_decisions()[0].kind(),
        ArtifactDecisionKind::Reuse
    );

    let previous = InputSnapshot::new(
        current.iter().map(|input| {
            if input.key() == adapter_key {
                InputFingerprint::new(adapter_key, written_field_296_parser_hash())
            } else {
                input
            }
        }),
        limits,
        &cancellation,
    )
    .unwrap();
    for input in current.iter().filter(|input| input.key() != adapter_key) {
        assert_eq!(previous.value(input.key()), Some(input.value()));
    }
    assert_eq!(previous.value(grammar_key), Some(grammar));
    let parent = summary(previous);
    let plan = plan_invalidation(&parent, &current, &graph, limits, &cancellation).unwrap();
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
    assert_eq!(plan.artifact_decisions()[0].artifact(), artifact_id);
    assert_eq!(
        plan.artifact_decisions()[0].kind(),
        ArtifactDecisionKind::Rebuild
    );
    assert!(
        plan.invalidated_nodes()
            .any(|node| node == FactNode::new(file_analysis_unit(file), FactDomain::Syntax))
    );
}

#[test]
fn written_fields_analyzer_change_reaches_both_deep_project_contexts() {
    let unavailable = FirstSliceService::new(2).unwrap();
    let identity = content_hash(b"unchanged-project-analyzer");
    let configured = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(FailingProjectAnalyzer {
            identity,
            error: FirstSliceProjectAnalysisError::Analysis,
            calls: Arc::new(AtomicUsize::new(0)),
        })),
    )
    .unwrap();
    let provider = |parser: ContentHash| {
        hash_static_components(&[
            PROVIDER_SET_SEED,
            parser.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            RESOLVER_BINARY_SEED,
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap()
    };
    assert_eq!(
        first_slice_provider_set_hash().unwrap(),
        provider(first_slice_parser_provider_hash().unwrap())
    );
    let previous_provider = provider(written_field_296_parser_hash());
    for (service, project) in [
        (&unavailable, b"unavailable".as_slice()),
        (&configured, identity.as_bytes().as_slice()),
    ] {
        let policy = crate::aggregate_source_recovery::policy_hash(
            service.analysis_limits.ir(),
            service.generation_budget,
        )
        .unwrap();
        let previous_structural =
            hash_static_components(&[previous_provider.as_bytes(), policy.as_bytes()]).unwrap();
        let current_structural = service
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap();
        assert_ne!(current_structural, previous_structural);
        let current_deep = service
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap();
        assert_eq!(
            current_deep,
            hash_static_components(&[
                PROJECT_PROVIDER_SET_SEED,
                current_structural.as_bytes(),
                project,
            ])
            .unwrap()
        );
        let previous_deep = hash_static_components(&[
            PROJECT_PROVIDER_SET_SEED,
            previous_structural.as_bytes(),
            project,
        ])
        .unwrap();
        assert_ne!(current_deep, previous_deep);
        assert_ne!(current_deep, current_structural);
    }
    assert_eq!(
        unavailable
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap(),
        configured
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap()
    );
    assert_ne!(
        unavailable
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap(),
        configured
            .provider_set_hash(FirstSliceIndexMode::Deep)
            .unwrap()
    );
}

#[test]
fn rust_bom_proof_context_invalidates_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/324",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn go_function_value_references_invalidate_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/325",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn complete_native_query_captures_invalidate_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/326",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn c_declaration_proofs_invalidate_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/327",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn written_native_semantics_invalidate_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/328",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn typescript_const_proofs_invalidate_preceding_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/330",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/503"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/255");
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/141")
    );
}

#[test]
fn bash_written_wrapper_proofs_invalidate_preceding_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/331",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/142")
    );
}

#[test]
fn eiffel_formal_receiver_reads_invalidate_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/332",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn cuda_native_proofs_invalidate_preceding_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/333",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/143")
    );
}

#[test]
fn c_local_address_proofs_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/334",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/144")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/144",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn python_module_main_references_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/335",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/145")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/145",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn php_ordinary_source_proofs_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/336",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        PROJECT_PROVIDER_SET_SEED,
        b"rootlight.first-slice.project-provider/32"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/146")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/146",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn javascript_written_bindings_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/337",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        PROJECT_PROVIDER_SET_SEED,
        b"rootlight.first-slice.project-provider/32"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/147")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/147",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn javascript_default_class_export_proofs_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/338",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        PROJECT_PROVIDER_SET_SEED,
        b"rootlight.first-slice.project-provider/32"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/148")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/148",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn rust_struct_member_ownership_invalidates_immediate_native_and_deep_contexts() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/339",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        PROJECT_PROVIDER_SET_SEED,
        b"rootlight.first-slice.project-provider/32"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/149")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/149",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
    let unavailable = FirstSliceService::new(2).unwrap();
    let project_identity = content_hash(b"unchanged-rust-project-provider");
    let configured = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(FailingProjectAnalyzer {
            identity: project_identity,
            error: FirstSliceProjectAnalysisError::Analysis,
            calls: Arc::new(AtomicUsize::new(0)),
        })),
    )
    .unwrap();
    let contexts: [(&FirstSliceService, &[u8]); 2] = [
        (&unavailable, b"unavailable"),
        (&configured, project_identity.as_bytes()),
    ];
    for (service, project) in contexts {
        let structural = service
            .provider_set_hash(FirstSliceIndexMode::Structural)
            .unwrap();
        let previous = hash_static_components(&[
            b"rootlight.first-slice.project-provider/29",
            structural.as_bytes(),
            project,
        ])
        .unwrap();
        assert_ne!(
            service
                .provider_set_hash(FirstSliceIndexMode::Deep)
                .unwrap(),
            previous
        );
    }
}

#[test]
fn ruby_written_bindings_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/340",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        PROJECT_PROVIDER_SET_SEED,
        b"rootlight.first-slice.project-provider/32"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/150")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/150",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn bash_module_references_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/341",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        PROJECT_PROVIDER_SET_SEED,
        b"rootlight.first-slice.project-provider/32"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/151")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/151",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn html_closing_tag_references_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/342",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        PROJECT_PROVIDER_SET_SEED,
        b"rootlight.first-slice.project-provider/32"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/152")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/152",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn assembly_written_owners_invalidate_immediate_parser_and_resolver_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/343",
        grammar.as_bytes(),
    ])
    .unwrap();
    let parser = first_slice_parser_provider_hash().unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        PROJECT_PROVIDER_SET_SEED,
        b"rootlight.first-slice.project-provider/32"
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(parser, previous_parser);
    assert_ne!(
        content_hash(RESOLVER_BINARY_SEED),
        content_hash(b"rootlight.first-slice.resolve/153")
    );
    for structural in [previous_parser, parser] {
        let previous = hash_static_components(&[
            PROVIDER_SET_SEED,
            structural.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            b"rootlight.first-slice.resolve/153",
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap();
        assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
    }
}

#[test]
fn cpp_nested_namespace_owners_invalidate_immediate_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/367",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
}

#[test]
fn provenance_source_groups_invalidate_immediate_host_admission_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let previous = hash_static_components(&[
        b"rootlight.first-slice.providers/11",
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous);
}

#[test]
fn native_refusal_recognition_invalidates_immediate_host_admission_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let provider = |policy: &[u8]| {
        hash_static_components(&[
            policy,
            parser.as_bytes(),
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            RESOLVER_PROVIDER_VERSION.as_bytes(),
            RESOLVER_BINARY_SEED,
            SEARCH_REVISION_SEED,
            INCREMENTAL_SCHEMA_VERSION.as_bytes(),
            DERIVED_PLAN_REVISION_SEED,
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
            SOURCE_FILE_FALLBACK_PROVIDER_SEED,
            container_sources::REVISION,
        ])
        .unwrap()
    };
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(
        first_slice_provider_set_hash().unwrap(),
        provider(PROVIDER_SET_SEED)
    );
    assert_ne!(
        first_slice_provider_set_hash().unwrap(),
        provider(b"rootlight.first-slice.providers/6")
    );
    assert_ne!(
        first_slice_provider_set_hash().unwrap(),
        provider(b"rootlight.first-slice.providers/10")
    );
}

#[test]
fn python_formal_rebinding_invalidates_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/347",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
}

#[test]
fn python_module_iterables_invalidate_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/348",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
}

#[test]
fn nushell_file_module_ownership_invalidates_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/352",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn erb_combined_ruby_invalidates_same_grammar_host_only_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let host_only = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/353",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), host_only);
}

#[test]
fn erb_block_reads_invalidate_same_grammar_syntax_only_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/354",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn markdown_host_completeness_invalidates_same_grammar_aggregate_only_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/355",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn markdown_handlebars_attribution_invalidates_same_grammar_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/356",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_ne!(first_slice_parser_provider_hash().unwrap(), previous);
}

#[test]
fn cpp_native_namespace_owners_invalidate_preceding_parser_identity() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/368",
        grammar.as_bytes(),
    ])
    .unwrap();
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
}

#[test]
fn symbol_envelope_metadata_invalidates_host_admission_identity() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        b"rootlight.first-slice.providers/12",
        parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
}

#[test]
fn trig_native_graphs_invalidate_preceding_analyzer_discovery_and_turtle_parser() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let previous_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/369",
        grammar.as_bytes(),
    ])
    .unwrap();
    let current_parser = first_slice_parser_provider_hash().unwrap();
    assert_ne!(current_parser, previous_parser);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    let previous_discovery = hash_static_components(&[
        PROVIDER_SET_SEED,
        current_parser.as_bytes(),
        b"1.95",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), previous_discovery);
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
    let registry = GrammarRegistry::audited().unwrap();
    let trig = registry
        .descriptors()
        .iter()
        .find(|descriptor| descriptor.language().as_str() == "trig")
        .unwrap();
    let turtle = registry
        .descriptors()
        .iter()
        .find(|descriptor| descriptor.language().as_str() == "turtle")
        .unwrap();
    assert_ne!(trig.language(), turtle.language());
    assert_eq!(trig.parser_sha256(), turtle.parser_sha256());
    assert_eq!(trig.grammar_source_sha256(), turtle.grammar_source_sha256());
    let old_turtle = hash_static_components(&[
        ANALYZER_BINARY_SEED,
        b"turtle",
        b"0.2.0",
        b"e9fda0651ae1c20788f50073766558391623ceaa482c0bd66a1597d0c4d46bb2",
        b"ab856e4c7669ecb8c65214e09fbb9477c8655c661cce55e0385ac356891f6b8d",
        b"no-scanner",
    ])
    .unwrap();
    assert_ne!(grammar_binary_digest(turtle).unwrap(), old_turtle);
}

#[test]
fn nquads_lowering_invalidates_preceding_analyzer_with_current_grammar() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/376",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
}

#[test]
fn nquads_discovery_invalidates_preceding_provider_with_current_parser() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.99",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
}

#[test]
fn dgraph_lowering_invalidates_preceding_analyzer_with_current_grammar() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/377",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(first_slice_parser_provider_hash().unwrap(), preceding);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
}

#[test]
fn dgraph_discovery_invalidates_preceding_provider_with_current_parser() {
    let parser = first_slice_parser_provider_hash().unwrap();
    let preceding = hash_static_components(&[
        PROVIDER_SET_SEED,
        parser.as_bytes(),
        b"1.100",
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding);
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/179");
    assert_eq!(PROVIDER_SET_SEED, b"rootlight.first-slice.providers/14");
}

// The counterfactual predecessor keeps today's grammar and all other identities
// fixed. It proves the analyzer bump is required, not that an old executable
// emitted the current Starlark artifact or accepted these source semantics.
fn starlark_preceding_parser_403() -> ContentHash {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/403",
        grammar.as_bytes(),
    ])
    .unwrap()
}

#[test]
fn starlark_native_scope_invalidates_preceding_analyzer_and_routes() {
    let current_parser = first_slice_parser_provider_hash().unwrap();
    let preceding_parser = starlark_preceding_parser_403();
    assert_ne!(current_parser, preceding_parser);
    for (parser, discovery, disposition) in [
        (
            preceding_parser,
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
        ),
        (
            current_parser,
            b"1.114".as_slice(),
            LANGUAGE_DISPOSITION_PROVIDER_SEED,
        ),
        (
            current_parser,
            DISCOVERY_MANIFEST_VERSION.as_bytes(),
            b"rootlight.first-slice.language-disposition/22".as_slice(),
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
        b"rootlight.first-slice.treesitter-structural/441"
    );
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn starlark_path_inputs_do_not_require_ambiguous_parser_route_fingerprints() {
    for (path, language, route_language) in [
        ("written.bzl", Some("starlark"), None),
        ("plain.rs", Some("rust"), None),
        ("shared.m", Some("matlab"), Some("matlab")),
        ("shared.m", Some("objective-c"), Some("objective-c")),
        ("shared.m", None, None),
    ] {
        let input = ManifestInput {
            file: FileId::from_bytes([41; 20]),
            path: path.to_owned(),
            content_hash: content_hash(b"route-contract"),
            bytes: 14,
            encoding: "utf-8".to_owned(),
            class: InputClass::Source,
            language_signals: Vec::new(),
            project_language_witnesses: Vec::new(),
            decisive_rule: None,
        };
        let expected = route_language.map(|language: &str| {
            hash_static_components(&[b"rootlight.file-parser-route/1", language.as_bytes()])
                .unwrap()
        });
        let route = file_parser_route_hash(&input, language).unwrap();
        assert_eq!(route, expected, "base {path}/{language:?}");
        let prepared =
            prepared_file_parser_route_hash(&input, language, &NativeFSharpAdmission::NotAttempted)
                .unwrap();
        assert_eq!(prepared, expected, "prepared {path}/{language:?}");
        assert_eq!(
            crate::graphql_query_admission::route_hash(
                &input,
                language,
                crate::graphql_query_admission::Admission::NotAttempted,
                prepared,
            )
            .unwrap(),
            expected,
            "non-query {path}/{language:?}"
        );
    }
}

#[test]
fn starlark_preceding_analyzer_rebuilds_cached_source_and_binding_artifacts() {
    let root = durable_test_tempdir();
    let bytes = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/starlark/primitives.bzl"
    );
    fs::write(root.path().join("written.bzl"), bytes).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(root.path(), &cancellation)
        .unwrap();
    assert_eq!(receipt.indexed_files, 1);
    let file = {
        let lease = service
            .generation_lease(receipt.generation, &cancellation)
            .unwrap();
        let document = lease.generation().document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == "written.bzl")
            .unwrap();
        assert_eq!(file.language, "starlark");
        assert_eq!(file.content_hash, content_hash(bytes));
        assert_eq!(
            file.evidence.source.as_ref().unwrap().content_hash(),
            content_hash(bytes)
        );
        for (name, kind) in [
            ("DOCKER_REGISTRY_URL", EntityKind::Variable),
            ("image_registry", EntityKind::Function),
            ("registry", EntityKind::Parameter),
            ("selected", EntityKind::Variable),
            ("REGISTERED_REGISTRY", EntityKind::Variable),
        ] {
            let entities: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.language == "starlark"
                        && entity.kind == kind
                        && entity.canonical_name == name
                        && entity.evidence.source.as_ref().is_some_and(|site| {
                            site.span().file() == file.id
                                && site.content_hash() == content_hash(bytes)
                        })
                })
                .collect();
            assert_eq!(entities.len(), 1, "native cached {name}");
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
            assert_eq!(definitions.len(), 1, "{name}");
            assert_eq!(definitions[0].syntax_kind, "starlark.name.definition");
            let span = definitions[0].source.span();
            assert_eq!(
                &bytes[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
                name.as_bytes()
            );
            assert_eq!(definitions[0].source.content_hash(), content_hash(bytes));
            if matches!(name, "DOCKER_REGISTRY_URL" | "registry" | "selected") {
                let references: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.file == file.id
                            && site.role == OccurrenceRole::Reference
                            && site.target == OccurrenceTarget::Resolved { symbol }
                    })
                    .collect();
                assert_eq!(references.len(), 1, "native cached Reference {name}");
                assert_eq!(
                    references[0].syntax_kind,
                    if name == "DOCKER_REGISTRY_URL" {
                        "starlark.module.reference"
                    } else {
                        "starlark.local.reference"
                    }
                );
                let span = references[0].source.span();
                assert_eq!(
                    &bytes[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()],
                    name.as_bytes()
                );
                assert_eq!(references[0].source.content_hash(), content_hash(bytes));
            }
        }
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.file == file.id && site.role == OccurrenceRole::Definition)
                .count(),
            5
        );
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.file == file.id && site.role == OccurrenceRole::Reference)
                .count(),
            3
        );
        assert!(
            document
                .relations
                .iter()
                .all(|relation| relation.predicate != RelationPredicate::Calls)
        );
        file.id
    };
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
    // The .bzl path selects Starlark directly; only ambiguous suffixes add
    // a separate route input beyond the mandatory file path fingerprint.
    let path = RelativePath::parse(Path::new("written.bzl")).unwrap();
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
    // The retained payload is real current output. Only its predecessor input
    // fingerprint is forged; source content, path, grammar and resolver stay fixed.
    let preceding = InputSnapshot::new(
        current.iter().map(|input| {
            if input.key() == adapter_key {
                InputFingerprint::new(adapter_key, starlark_preceding_parser_403())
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

#[test]
fn typescript_callback_callee_binding_invalidates_preceding_analyzer_only() {
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/409",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    let registry = GrammarRegistry::audited().unwrap();
    let descriptor = registry.get(GrammarFamily::TypeScript).unwrap();
    let preceding_native = hash_static_components(&[
        b"rootlight.first-slice.treesitter-structural/409",
        descriptor.language().as_str().as_bytes(),
        descriptor.grammar_version().as_bytes(),
        descriptor.grammar_source_sha256().as_bytes(),
        descriptor.parser_sha256().as_bytes(),
        descriptor
            .scanner_sha256()
            .unwrap_or("no-scanner")
            .as_bytes(),
    ])
    .unwrap();
    assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding_native);
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/503"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/255");
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    assert_eq!(
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        b"rootlight.first-slice.language-disposition/27"
    );
}

#[test]
fn typescript_own_signatures_rebuild_preceding_analyzer_and_keep_durable_source() {
    fn assert_generation(
        service: &FirstSliceService,
        receipt: &FirstSliceIndexReceipt,
        bytes: &[u8],
    ) -> (FileId, BTreeSet<SymbolId>) {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == "src/core/util/next-tick.ts")
            .unwrap();
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(bytes.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(bytes));
        let whole = SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
            content_hash(bytes),
            None,
        );
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, bytes);
        let functions: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Function
                    && entity.language == "typescript"
                    && entity.canonical_name == "nextTick"
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        source.span().file() == file.id
                            && source.content_hash() == content_hash(bytes)
                    })
            })
            .collect();
        assert_eq!(functions.len(), 4, "all actual written owners survive");
        let symbols: BTreeSet<_> = functions.iter().map(|entity| entity.id).collect();
        assert_eq!(symbols.len(), 4);
        for symbol in &symbols {
            assert!(document.occurrences.iter().any(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().file() == file.id
                    && site.target == OccurrenceTarget::Resolved { symbol: *symbol }
                    && site.source.content_hash() == content_hash(bytes)
            }));
        }
        assert_eq!(
            snapshot.metadata().provider_set_hash(),
            service
                .provider_set_hash(FirstSliceIndexMode::Structural)
                .unwrap()
        );
        (file.id, symbols)
    }

    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let bytes: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_signature_proof/next-tick.ts"
    );
    let path = source.path().join("src/core/util/next-tick.ts");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    let (file, symbols) = assert_generation(&service, &first, bytes);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        first
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/503"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/255");
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/410",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    let registry = GrammarRegistry::audited().unwrap();
    let descriptor = registry.get(GrammarFamily::TypeScript).unwrap();
    let preceding_native = hash_static_components(&[
        b"rootlight.first-slice.treesitter-structural/410",
        descriptor.language().as_str().as_bytes(),
        descriptor.grammar_version().as_bytes(),
        descriptor.grammar_source_sha256().as_bytes(),
        descriptor.parser_sha256().as_bytes(),
        descriptor
            .scanner_sha256()
            .unwrap_or("no-scanner")
            .as_bytes(),
    ])
    .unwrap();
    assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding_native);

    {
        let current = service.incremental_inputs.get(&first.generation).unwrap();
        let retained = service
            .structural_artifacts
            .generation(first.generation)
            .unwrap();
        assert_eq!(retained.len(), 1);
        let limits = PlanningLimits::default();
        let adapter_key = InputKey::AdapterVersion(
            derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id(),
        );
        let grammar_key = InputKey::GrammarVersion(
            derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
        );
        assert_eq!(current.value(grammar_key), Some(grammar));
        assert_eq!(
            current.value(InputKey::FileContent(file)),
            Some(content_hash(bytes))
        );
        assert_eq!(
            current.value(adapter_key),
            Some(first_slice_parser_provider_hash().unwrap())
        );
        let keys = incremental_input_keys(current, current, &cancellation).unwrap();
        let passes = first_slice_passes().unwrap();
        let (nodes, edges) = first_slice_dependency_parts(
            first.repository,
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
        let graph =
            DependencyGraph::new(nodes, edges, &registry, graph_limits, &cancellation).unwrap();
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

        // Current real facts carry a counterfactual old input fingerprint here.
        // This proves planning invalidation, not execution of the old binary.
        let preceding = InputSnapshot::new(
            current.iter().map(|input| {
                if input.key() == adapter_key {
                    InputFingerprint::new(adapter_key, preceding_parser)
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
        let previous = summary(preceding);
        let plan = plan_invalidation(&previous, current, &graph, limits, &cancellation).unwrap();
        assert_eq!(
            plan.changes()
                .changes()
                .iter()
                .map(|input| input.key())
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
            plan.invalidated_nodes().any(|node| {
                node == FactNode::new(file_analysis_unit(file), FactDomain::Syntax)
            })
        );
        for domain in local_semantic_domains().iter() {
            assert!(
                plan.invalidated_nodes()
                    .any(|node| { node == FactNode::new(file_analysis_unit(file), domain) }),
                "{domain:?}"
            );
        }
    }

    let edited_bytes = std::str::from_utf8(bytes)
        .unwrap()
        .replacen(
            "  pending = false\r\n  const copies",
            "  pending = true\r\n  const copies",
            1,
        )
        .into_bytes();
    assert_ne!(edited_bytes, bytes);
    fs::write(&path, &edited_bytes).unwrap();
    let edited = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(
        assert_generation(&service, &edited, &edited_bytes).1,
        symbols
    );
    fs::write(&path, bytes).unwrap();
    let restored = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(restored.generation, edited.generation);
    assert_eq!(assert_generation(&service, &restored, bytes).1, symbols);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
    drop(service);
    fs::write(&path, b"changed after publication\n").unwrap();
    let mut reopened = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    for (receipt, physical) in [
        (&first, bytes),
        (&edited, edited_bytes.as_slice()),
        (&restored, bytes),
    ] {
        assert_eq!(assert_generation(&reopened, receipt, physical).1, symbols);
    }
    fs::write(&path, bytes).unwrap();
    assert_eq!(
        reopened
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
}

#[test]
fn typescript_object_scopes_rebuild_preceding_analyzer_and_keep_durable_owners() {
    const PATH: &str = "types/test/object-methods.ts";
    const ORIGINAL: &[u8] = concat!(
        "register({ render(createElement) { return 1 } });\n",
        "register({ render(createElement) { consume((inner: number) => inner); return 2 } });\n",
    )
    .as_bytes();
    const EDITED: &[u8] = concat!(
        "register({ render(createElement) { consume((added: number) => added); return 1 } });\n",
        "register({ render(createElement) { consume((inner: number) => inner); return 2 } });\n",
    )
    .as_bytes();

    fn assert_generation(
        service: &FirstSliceService,
        receipt: &FirstSliceIndexReceipt,
        bytes: &[u8],
    ) -> (FileId, Vec<(SymbolId, SymbolId)>) {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == PATH)
            .unwrap();
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(bytes.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(bytes));
        let whole = SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
            content_hash(bytes),
            None,
        );
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, bytes);
        let mut methods: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Method
                    && entity.language == "typescript"
                    && entity.canonical_name == "render"
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        source.span().file() == file.id
                            && source.repository() == receipt.repository
                            && source.generation() == receipt.generation
                            && source.content_hash() == content_hash(bytes)
                    })
            })
            .collect();
        methods.sort_by_key(|entity| entity.evidence.source.as_ref().unwrap().span().start_byte());
        assert_eq!(
            methods.len(),
            2,
            "both written objects retain their Methods"
        );
        let mut owners = Vec::new();
        for method in methods {
            let span = method.evidence.source.as_ref().unwrap().span();
            let start = usize::try_from(span.start_byte()).unwrap();
            assert_eq!(&bytes[start..start + 6], b"render");
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source.span().file() == file.id
                            && site.source.span().start_byte() == span.start_byte()
                            && site.source.span().end_byte() == span.start_byte() + 6
                            && site.source.content_hash() == content_hash(bytes)
                            && site.target == OccurrenceTarget::Resolved { symbol: method.id }
                    })
                    .count(),
                1
            );
            let mut signatures = 0;
            for envelope in document
                .extensions
                .iter()
                .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            {
                let signature = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                    && signature.subject() == rootlight_ir::FactRef::Entity(method.id)
                {
                    assert!(!signature.is_truncated());
                    assert_eq!(signature.text(), "(createElement)");
                    let evidence = envelope.evidence.source.as_ref().unwrap();
                    assert_eq!(evidence.repository(), receipt.repository);
                    assert_eq!(evidence.generation(), receipt.generation);
                    assert_eq!(evidence.content_hash(), content_hash(bytes));
                    assert_eq!(
                        evidence.span(),
                        SourceSpan::new(file.id, span.start_byte() + 6, span.start_byte() + 21)
                            .unwrap()
                    );
                    signatures += 1;
                }
            }
            assert_eq!(signatures, 1, "one source-exact own header per Method");
            let parameters: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Parameter
                        && entity.language == "typescript"
                        && entity.canonical_name == "createElement"
                        && entity.container == Some(rootlight_ir::ContainerRef::Entity(method.id))
                })
                .collect();
            assert_eq!(parameters.len(), 1);
            let parameter = parameters[0];
            let evidence = parameter.evidence.source.as_ref().unwrap();
            assert_eq!(evidence.repository(), receipt.repository);
            assert_eq!(evidence.generation(), receipt.generation);
            assert_eq!(evidence.span().file(), file.id);
            assert_eq!(evidence.content_hash(), content_hash(bytes));
            assert_eq!(evidence.span().start_byte(), span.start_byte() + 7);
            assert_eq!(evidence.span().end_byte(), span.start_byte() + 20);
            assert_eq!(&bytes[start + 7..start + 20], b"createElement");
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && &site.source == evidence
                            && site.target
                                == OccurrenceTarget::Resolved {
                                    symbol: parameter.id,
                                }
                    })
                    .count(),
                1
            );
            assert!(document.relations.iter().any(|relation| {
                relation.predicate == RelationPredicate::Contains
                    && relation.subject == RelationEndpoint::Entity(method.id)
                    && relation.object == RelationEndpoint::Entity(parameter.id)
            }));
            owners.push((method.id, parameter.id));
        }
        assert_ne!(owners[0].0, owners[1].0);
        assert_ne!(owners[0].1, owners[1].1);
        assert!(
            !document.entities.iter().any(|entity| {
                matches!(entity.kind, EntityKind::Function | EntityKind::Closure)
            })
        );
        assert!(!document.relations.iter().any(|relation| {
            matches!(
                relation.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            )
        }));
        assert_eq!(
            snapshot.metadata().provider_set_hash(),
            service
                .provider_set_hash(FirstSliceIndexMode::Structural)
                .unwrap()
        );
        (file.id, owners)
    }

    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, ORIGINAL).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    let (file, owners) = assert_generation(&service, &first, ORIGINAL);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        first
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/503"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/255");
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/411",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    let registry = GrammarRegistry::audited().unwrap();
    let descriptor = registry.get(GrammarFamily::TypeScript).unwrap();
    let preceding_native = hash_static_components(&[
        b"rootlight.first-slice.treesitter-structural/411",
        descriptor.language().as_str().as_bytes(),
        descriptor.grammar_version().as_bytes(),
        descriptor.grammar_source_sha256().as_bytes(),
        descriptor.parser_sha256().as_bytes(),
        descriptor
            .scanner_sha256()
            .unwrap_or("no-scanner")
            .as_bytes(),
    ])
    .unwrap();
    assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding_native);

    {
        let current = service.incremental_inputs.get(&first.generation).unwrap();
        let retained = service
            .structural_artifacts
            .generation(first.generation)
            .unwrap();
        assert_eq!(retained.len(), 1);
        let limits = PlanningLimits::default();
        let adapter_key = InputKey::AdapterVersion(
            derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id(),
        );
        let grammar_key = InputKey::GrammarVersion(
            derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
        );
        assert_eq!(current.value(grammar_key), Some(grammar));
        assert_eq!(
            current.value(InputKey::FileContent(file)),
            Some(content_hash(ORIGINAL))
        );
        assert_eq!(
            current.value(adapter_key),
            Some(first_slice_parser_provider_hash().unwrap())
        );
        let keys = incremental_input_keys(current, current, &cancellation).unwrap();
        let passes = first_slice_passes().unwrap();
        let (nodes, edges) = first_slice_dependency_parts(
            first.repository,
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
        let graph =
            DependencyGraph::new(nodes, edges, &registry, graph_limits, &cancellation).unwrap();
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

        // These current facts carry a counterfactual 411 fingerprint solely to
        // test planning. No old query extraction or old executable ran here.
        let preceding = InputSnapshot::new(
            current.iter().map(|input| {
                if input.key() == adapter_key {
                    InputFingerprint::new(adapter_key, preceding_parser)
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
        let previous = summary(preceding);
        let plan = plan_invalidation(&previous, current, &graph, limits, &cancellation).unwrap();
        assert_eq!(
            plan.changes()
                .changes()
                .iter()
                .map(|input| input.key())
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

    fs::write(&path, EDITED).unwrap();
    let edited = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(edited.parent, Some(first.generation));
    assert_eq!(assert_generation(&service, &edited, EDITED).1, owners);
    fs::write(&path, ORIGINAL).unwrap();
    let restored = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(restored.generation, edited.generation);
    assert_eq!(assert_generation(&service, &restored, ORIGINAL).1, owners);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
    drop(service);
    fs::write(&path, b"changed after publication\n").unwrap();
    let mut reopened = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    for (receipt, physical) in [(&first, ORIGINAL), (&edited, EDITED), (&restored, ORIGINAL)] {
        assert_eq!(assert_generation(&reopened, receipt, physical).1, owners);
    }
    fs::write(&path, ORIGINAL).unwrap();
    assert_eq!(
        reopened
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
}

#[test]
fn typescript_interface_headers_rebuild_preceding_analyzer_and_keep_durable_source() {
    const PATH: &str = "types/test/interface-headers.ts";
    const ORIGINAL: &[u8] = concat!(
        "interface Local { item: string; }\n",
        "export interface Public<T> extends Local { value: T; }\n",
    )
    .as_bytes();
    const EDITED: &[u8] = concat!(
        "interface Local { added: number; item: string; }\n",
        "export interface Public<T> extends Local { value: T; extra?: boolean; }\n",
    )
    .as_bytes();

    fn assert_generation(
        service: &FirstSliceService,
        receipt: &FirstSliceIndexReceipt,
        bytes: &[u8],
    ) -> (FileId, Vec<(SymbolId, SymbolId)>) {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == PATH)
            .unwrap();
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(bytes.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(bytes));
        let whole = SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
            content_hash(bytes),
            None,
        );
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, bytes);
        let text = std::str::from_utf8(bytes).unwrap();
        let mut owners = Vec::new();
        for (name, field_name, header, field_written) in [
            ("Local", "item", "interface Local", "item: string"),
            (
                "Public",
                "value",
                "interface Public<T> extends Local",
                "value: T",
            ),
        ] {
            // These offsets describe the deliberately simple authored fixture,
            // not a parser or production header-selection algorithm.
            let start = text.find(header).unwrap();
            let end = start + text[start..].find("}\n").unwrap() + 1;
            let name_start = start + "interface ".len();
            let entities: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Interface
                        && entity.language == "typescript"
                        && entity.canonical_name == name
                })
                .collect();
            assert_eq!(entities.len(), 1);
            let entity = entities[0];
            let evidence = entity.evidence.source.as_ref().unwrap();
            let interface_source = SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, start as u64, end as u64).unwrap(),
                content_hash(bytes),
                None,
            );
            assert_eq!(evidence, &interface_source);
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source
                                == SourceRef::new(
                                    receipt.repository,
                                    receipt.generation,
                                    SourceSpan::new(
                                        file.id,
                                        name_start as u64,
                                        (name_start + name.len()) as u64,
                                    )
                                    .unwrap(),
                                    content_hash(bytes),
                                    None,
                                )
                            && site.target == OccurrenceTarget::Resolved { symbol: entity.id }
                    })
                    .count(),
                1,
                "one exact written Interface-name Definition"
            );
            let mut headers = 0;
            for envelope in document
                .extensions
                .iter()
                .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            {
                let signature = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                    && signature.subject() == rootlight_ir::FactRef::Entity(entity.id)
                {
                    assert!(!signature.is_truncated());
                    assert_eq!(signature.text(), header);
                    assert_eq!(
                        signature.complete_text_hash(),
                        content_hash(header.as_bytes())
                    );
                    let source = envelope.evidence.source.as_ref().unwrap();
                    assert_eq!(source.repository(), receipt.repository);
                    assert_eq!(source.generation(), receipt.generation);
                    assert_eq!(source.content_hash(), content_hash(bytes));
                    assert_eq!(
                        source.span(),
                        SourceSpan::new(file.id, start as u64, (start + header.len()) as u64)
                            .unwrap()
                    );
                    headers += 1;
                }
            }
            assert_eq!(
                headers, 1,
                "one complete subject-bound own Interface header"
            );
            assert!(document.skipped_regions.iter().all(|gap| {
                gap.detail != "signature-capture-unavailable"
                    || gap.source.span() != interface_source.span()
            }));
            let fields: Vec<_> = document
                .entities
                .iter()
                .filter(|field| {
                    field.kind == EntityKind::Field
                        && field.language == "typescript"
                        && field.canonical_name == field_name
                        && field.container == Some(rootlight_ir::ContainerRef::Entity(entity.id))
                })
                .collect();
            assert_eq!(fields.len(), 1);
            let field = fields[0];
            let field_start = text.find(field_written).unwrap();
            let field_source = SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(
                    file.id,
                    field_start as u64,
                    (field_start + field_written.len()) as u64,
                )
                .unwrap(),
                content_hash(bytes),
                None,
            );
            assert_eq!(field.evidence.source.as_ref(), Some(&field_source));
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source
                                == SourceRef::new(
                                    receipt.repository,
                                    receipt.generation,
                                    SourceSpan::new(
                                        file.id,
                                        field_start as u64,
                                        (field_start + field_name.len()) as u64,
                                    )
                                    .unwrap(),
                                    content_hash(bytes),
                                    None,
                                )
                            && site.target == OccurrenceTarget::Resolved { symbol: field.id }
                    })
                    .count(),
                1,
                "one exact written Field-name Definition"
            );
            let edges: Vec<_> = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(entity.id)
                        && edge.object == RelationEndpoint::Entity(field.id)
                })
                .collect();
            assert_eq!(edges.len(), 1);
            let edge_source = edges[0].evidence.source.as_ref().unwrap();
            assert_eq!(edge_source.repository(), receipt.repository);
            assert_eq!(edge_source.generation(), receipt.generation);
            assert_eq!(edge_source.content_hash(), content_hash(bytes));
            assert_eq!(edge_source.span().file(), file.id);
            assert!(edge_source.span().start_byte() <= field_source.span().start_byte());
            assert!(field_source.span().end_byte() <= edge_source.span().end_byte());
            owners.push((entity.id, field.id));
        }
        assert_ne!(owners[0].0, owners[1].0);
        assert_ne!(owners[0].1, owners[1].1);
        assert!(!document.relations.iter().any(|edge| {
            matches!(
                edge.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            )
        }));
        assert_eq!(
            snapshot.metadata().provider_set_hash(),
            service
                .provider_set_hash(FirstSliceIndexMode::Structural)
                .unwrap()
        );
        (file.id, owners)
    }

    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, ORIGINAL).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    let (file, owners) = assert_generation(&service, &first, ORIGINAL);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        first
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/503"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/255");
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/412",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    let registry = GrammarRegistry::audited().unwrap();
    let descriptor = registry.get(GrammarFamily::TypeScript).unwrap();
    let preceding_native = hash_static_components(&[
        b"rootlight.first-slice.treesitter-structural/412",
        descriptor.language().as_str().as_bytes(),
        descriptor.grammar_version().as_bytes(),
        descriptor.grammar_source_sha256().as_bytes(),
        descriptor.parser_sha256().as_bytes(),
        descriptor
            .scanner_sha256()
            .unwrap_or("no-scanner")
            .as_bytes(),
    ])
    .unwrap();
    assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding_native);

    {
        let current = service.incremental_inputs.get(&first.generation).unwrap();
        let retained = service
            .structural_artifacts
            .generation(first.generation)
            .unwrap();
        assert_eq!(retained.len(), 1);
        let limits = PlanningLimits::default();
        let adapter_key = InputKey::AdapterVersion(
            derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id(),
        );
        let grammar_key = InputKey::GrammarVersion(
            derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
        );
        assert_eq!(current.value(grammar_key), Some(grammar));
        assert_eq!(
            current.value(InputKey::FileContent(file)),
            Some(content_hash(ORIGINAL))
        );
        assert_eq!(
            current.value(adapter_key),
            Some(first_slice_parser_provider_hash().unwrap())
        );
        let keys = incremental_input_keys(current, current, &cancellation).unwrap();
        let passes = first_slice_passes().unwrap();
        let (nodes, edges) = first_slice_dependency_parts(
            first.repository,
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
        let graph =
            DependencyGraph::new(nodes, edges, &registry, graph_limits, &cancellation).unwrap();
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

        // These current facts carry a counterfactual 412 fingerprint solely to
        // test planning. No old query extraction or old executable ran here.
        let preceding = InputSnapshot::new(
            current.iter().map(|input| {
                if input.key() == adapter_key {
                    InputFingerprint::new(adapter_key, preceding_parser)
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
        let previous = summary(preceding);
        let plan = plan_invalidation(&previous, current, &graph, limits, &cancellation).unwrap();
        assert_eq!(
            plan.changes()
                .changes()
                .iter()
                .map(|input| input.key())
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
        assert_eq!(local_semantic_domains().iter().count(), 4);
        for domain in local_semantic_domains().iter() {
            assert!(
                plan.invalidated_nodes()
                    .any(|node| node == FactNode::new(file_analysis_unit(file), domain)),
                "{domain:?}"
            );
        }
    }

    fs::write(&path, EDITED).unwrap();
    let edited = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(edited.parent, Some(first.generation));
    assert_eq!(assert_generation(&service, &edited, EDITED).1, owners);
    fs::write(&path, ORIGINAL).unwrap();
    let restored = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(restored.generation, edited.generation);
    assert_eq!(assert_generation(&service, &restored, ORIGINAL).1, owners);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
    drop(service);
    fs::write(&path, b"changed after publication\n").unwrap();
    let mut reopened = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    for (receipt, physical) in [(&first, ORIGINAL), (&edited, EDITED), (&restored, ORIGINAL)] {
        assert_eq!(assert_generation(&reopened, receipt, physical).1, owners);
    }
    fs::write(&path, ORIGINAL).unwrap();
    assert_eq!(
        reopened
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
}

#[test]
fn typescript_type_headers_rebuild_preceding_analyzer_and_keep_durable_source() {
    const PATH: &str = "types/test/type-headers.ts";
    const ORIGINAL: &[u8] = concat!(
        "class Local { method() { return 1; } }\n",
        "export const enum Mode { First, Second }\n",
    )
    .as_bytes();
    const EDITED: &[u8] = concat!(
        "class Local { method() { return 2; } added() {} }\n",
        "export const enum Mode { First, Second, Third }\n",
    )
    .as_bytes();

    fn assert_generation(
        service: &FirstSliceService,
        receipt: &FirstSliceIndexReceipt,
        bytes: &[u8],
    ) -> (FileId, Vec<SymbolId>) {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == PATH)
            .unwrap();
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(bytes.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(bytes));
        let whole = SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
            content_hash(bytes),
            None,
        );
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, bytes);
        let modules: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module
                    && entity.language == "typescript"
                    && entity.canonical_name == PATH
            })
            .collect();
        assert_eq!(modules.len(), 1);
        let module = modules[0];
        assert_eq!(
            module.container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        assert_eq!(module.evidence.source.as_ref(), Some(&whole));
        let text = std::str::from_utf8(bytes).unwrap();
        let mut owners = vec![module.id];
        for (kind, name, header) in [
            (EntityKind::Class, "Local", "class Local"),
            (EntityKind::Enum, "Mode", "const enum Mode"),
        ] {
            // Offsets describe these deliberately simple authored fixtures.
            let start = text.find(header).unwrap();
            let end = start + text[start..].find("}\n").unwrap() + 1;
            let name_start = start + header.len() - name.len();
            let declaration_span = SourceSpan::new(
                file.id,
                u64::try_from(start).unwrap(),
                u64::try_from(end).unwrap(),
            )
            .unwrap();
            let name_span = SourceSpan::new(
                file.id,
                u64::try_from(name_start).unwrap(),
                u64::try_from(name_start + name.len()).unwrap(),
            )
            .unwrap();
            let entities: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == kind
                        && entity.language == "typescript"
                        && entity.canonical_name == name
                        && entity.container == Some(rootlight_ir::ContainerRef::Entity(module.id))
                })
                .collect();
            assert_eq!(entities.len(), 1);
            let entity = entities[0];
            let declaration_source = SourceRef::new(
                receipt.repository,
                receipt.generation,
                declaration_span,
                content_hash(bytes),
                None,
            );
            assert_eq!(entity.evidence.source.as_ref(), Some(&declaration_source));
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source
                                == SourceRef::new(
                                    receipt.repository,
                                    receipt.generation,
                                    name_span,
                                    content_hash(bytes),
                                    None,
                                )
                            && site.enclosing == Some(module.id)
                            && site.target == OccurrenceTarget::Resolved { symbol: entity.id }
                    })
                    .count(),
                1,
                "one exact written type-name Definition"
            );
            let edges: Vec<_> = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(module.id)
                        && edge.object == RelationEndpoint::Entity(entity.id)
                })
                .collect();
            assert_eq!(edges.len(), 1);
            let edge_source = edges[0].evidence.source.as_ref().unwrap();
            assert_eq!(edge_source.repository(), receipt.repository);
            assert_eq!(edge_source.generation(), receipt.generation);
            assert_eq!(edge_source.content_hash(), content_hash(bytes));
            assert_eq!(edge_source.span().file(), file.id);
            assert!(edge_source.span().start_byte() <= declaration_span.start_byte());
            assert!(declaration_span.end_byte() <= edge_source.span().end_byte());
            let mut headers = 0;
            for envelope in document
                .extensions
                .iter()
                .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            {
                let signature = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                    && signature.subject() == rootlight_ir::FactRef::Entity(entity.id)
                {
                    assert!(!signature.is_truncated());
                    assert_eq!(signature.text(), header);
                    assert_eq!(
                        signature.complete_text_hash(),
                        content_hash(header.as_bytes())
                    );
                    let source = envelope.evidence.source.as_ref().unwrap();
                    assert_eq!(source.repository(), receipt.repository);
                    assert_eq!(source.generation(), receipt.generation);
                    assert_eq!(source.content_hash(), content_hash(bytes));
                    assert_eq!(
                        source.span(),
                        SourceSpan::new(
                            file.id,
                            u64::try_from(start).unwrap(),
                            u64::try_from(start + header.len()).unwrap(),
                        )
                        .unwrap()
                    );
                    headers += 1;
                }
            }
            assert_eq!(headers, 1, "one complete subject-bound own type header");
            assert!(document.skipped_regions.iter().all(|gap| {
                gap.detail != "signature-capture-unavailable"
                    || gap.source.span() != declaration_span
            }));
            owners.push(entity.id);
        }
        assert_eq!(owners.iter().collect::<BTreeSet<_>>().len(), 3);
        assert!(!document.relations.iter().any(|edge| {
            matches!(
                edge.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            )
        }));
        assert_eq!(
            snapshot.metadata().provider_set_hash(),
            service
                .provider_set_hash(FirstSliceIndexMode::Structural)
                .unwrap()
        );
        (file.id, owners)
    }

    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, ORIGINAL).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    let (file, owners) = assert_generation(&service, &first, ORIGINAL);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        first
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/503"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/255");
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/413",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    let registry = GrammarRegistry::audited().unwrap();
    let descriptor = registry.get(GrammarFamily::TypeScript).unwrap();
    let preceding_native = hash_static_components(&[
        b"rootlight.first-slice.treesitter-structural/413",
        descriptor.language().as_str().as_bytes(),
        descriptor.grammar_version().as_bytes(),
        descriptor.grammar_source_sha256().as_bytes(),
        descriptor.parser_sha256().as_bytes(),
        descriptor
            .scanner_sha256()
            .unwrap_or("no-scanner")
            .as_bytes(),
    ])
    .unwrap();
    assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding_native);

    {
        let current = service.incremental_inputs.get(&first.generation).unwrap();
        let retained = service
            .structural_artifacts
            .generation(first.generation)
            .unwrap();
        assert_eq!(retained.len(), 1);
        let limits = PlanningLimits::default();
        let adapter_key = InputKey::AdapterVersion(
            derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id(),
        );
        let grammar_key = InputKey::GrammarVersion(
            derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
        );
        assert_eq!(current.value(grammar_key), Some(grammar));
        assert_eq!(
            current.value(InputKey::FileContent(file)),
            Some(content_hash(ORIGINAL))
        );
        assert_eq!(
            current.value(adapter_key),
            Some(first_slice_parser_provider_hash().unwrap())
        );
        let keys = incremental_input_keys(current, current, &cancellation).unwrap();
        let passes = first_slice_passes().unwrap();
        let (nodes, edges) = first_slice_dependency_parts(
            first.repository,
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
        let graph =
            DependencyGraph::new(nodes, edges, &registry, graph_limits, &cancellation).unwrap();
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

        // These current facts carry a counterfactual 413 fingerprint solely to
        // test planning. No old query extraction or old executable ran here.
        let preceding = InputSnapshot::new(
            current.iter().map(|input| {
                if input.key() == adapter_key {
                    InputFingerprint::new(adapter_key, preceding_parser)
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
        let previous = summary(preceding);
        let plan = plan_invalidation(&previous, current, &graph, limits, &cancellation).unwrap();
        assert_eq!(
            plan.changes()
                .changes()
                .iter()
                .map(|input| input.key())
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
        assert_eq!(local_semantic_domains().iter().count(), 4);
        for domain in local_semantic_domains().iter() {
            assert!(
                plan.invalidated_nodes()
                    .any(|node| node == FactNode::new(file_analysis_unit(file), domain)),
                "{domain:?}"
            );
        }
    }

    fs::write(&path, EDITED).unwrap();
    let edited = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(edited.parent, Some(first.generation));
    assert_eq!(assert_generation(&service, &edited, EDITED).1, owners);
    fs::write(&path, ORIGINAL).unwrap();
    let restored = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(restored.generation, edited.generation);
    assert_eq!(assert_generation(&service, &restored, ORIGINAL).1, owners);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
    drop(service);
    fs::write(&path, b"changed after publication\n").unwrap();
    let mut reopened = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    for (receipt, physical) in [(&first, ORIGINAL), (&edited, EDITED), (&restored, ORIGINAL)] {
        assert_eq!(assert_generation(&reopened, receipt, physical).1, owners);
    }
    fs::write(&path, ORIGINAL).unwrap();
    assert_eq!(
        reopened
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
}

#[test]
fn typescript_members_rebuild_preceding_analyzer_and_keep_durable_owners() {
    const PATH: &str = "src/members.ts";
    const ORIGINAL: &[u8] = concat!(
        "class Local {\n  private value = 1\n}\n",
        "export const enum Mode {\n  GET = 'get',\n  TOUCH,\n}\n",
    )
    .as_bytes();
    const EDITED: &[u8] = concat!(
        "class Local {\n  private value = 2\n}\n",
        "export const enum Mode {\n  GET = 'set',\n  TOUCH,\n}\n",
    )
    .as_bytes();

    fn physical(
        receipt: &FirstSliceIndexReceipt,
        file: FileId,
        bytes: &[u8],
        start: usize,
        end: usize,
    ) -> SourceRef {
        SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(
                file,
                u64::try_from(start).unwrap(),
                u64::try_from(end).unwrap(),
            )
            .unwrap(),
            content_hash(bytes),
            None,
        )
    }

    fn binding(
        document: &rootlight_ir::NormalizedIrDocument,
        name: &str,
        kind: EntityKind,
        name_source: &SourceRef,
        declaration_source: &SourceRef,
        parent: SymbolId,
    ) -> SymbolId {
        let definitions: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == *name_source)
            .collect();
        assert_eq!(definitions.len(), 1, "one exact written Definition: {name}");
        assert_eq!(definitions[0].enclosing, Some(parent));
        assert_eq!(
            definitions[0].syntactic_text_hash,
            content_hash(name.as_bytes())
        );
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("written Definition resolves to its retained declaration")
        };
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(entity.kind, kind);
        assert_eq!(entity.language, "typescript");
        assert_eq!(entity.canonical_name, name);
        assert_eq!(
            entity.container,
            Some(rootlight_ir::ContainerRef::Entity(parent))
        );
        assert_eq!(entity.evidence.source.as_ref(), Some(declaration_source));
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(parent)
                    && edge.object == RelationEndpoint::Entity(symbol)
            })
            .collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].evidence.source.as_ref(), Some(declaration_source));
        symbol
    }

    fn assert_generation(
        service: &FirstSliceService,
        receipt: &FirstSliceIndexReceipt,
        bytes: &[u8],
    ) -> (FileId, Vec<SymbolId>) {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == PATH)
            .unwrap();
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(bytes.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(bytes));
        let whole = physical(receipt, file.id, bytes, 0, bytes.len());
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, bytes);
        let modules: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module
                    && entity.language == "typescript"
                    && entity.canonical_name == PATH
            })
            .collect();
        assert_eq!(modules.len(), 1);
        let module = modules[0];
        assert_eq!(
            module.container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        assert_eq!(module.evidence.source.as_ref(), Some(&whole));
        let text = std::str::from_utf8(bytes).unwrap();
        let mut owners = vec![module.id];
        for (kind, name, header) in [
            (EntityKind::Class, "Local", "class Local"),
            (EntityKind::Enum, "Mode", "const enum Mode"),
        ] {
            let start = text.find(header).unwrap();
            let end = start + text[start..].find("\n}").unwrap() + 2;
            let name_start = start + header.len() - name.len();
            let declaration = physical(receipt, file.id, bytes, start, end);
            let name_source =
                physical(receipt, file.id, bytes, name_start, name_start + name.len());
            let owner = binding(document, name, kind, &name_source, &declaration, module.id);
            let mut headers = 0;
            for envelope in document
                .extensions
                .iter()
                .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            {
                let signature = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                    && signature.subject() == rootlight_ir::FactRef::Entity(owner)
                {
                    assert!(!signature.is_truncated());
                    assert_eq!(signature.text(), header);
                    assert_eq!(
                        signature.complete_text_hash(),
                        content_hash(header.as_bytes())
                    );
                    assert_eq!(
                        envelope.evidence.source.as_ref(),
                        Some(&physical(
                            receipt,
                            file.id,
                            bytes,
                            start,
                            start + header.len()
                        ))
                    );
                    headers += 1;
                }
            }
            assert_eq!(
                headers, 1,
                "one complete header belongs to this member parent"
            );
            assert!(document.skipped_regions.iter().all(|gap| {
                gap.detail != "signature-capture-unavailable"
                    || gap.source.span() != declaration.span()
            }));
            owners.push(owner);
        }
        let field = if bytes == EDITED {
            "private value = 2"
        } else {
            "private value = 1"
        };
        let initialized = if bytes == EDITED {
            "GET = 'set'"
        } else {
            "GET = 'get'"
        };
        for (kind, name, written, parent) in [
            (EntityKind::Field, "value", field, owners[1]),
            (EntityKind::Constant, "GET", initialized, owners[2]),
            (EntityKind::Constant, "TOUCH", "TOUCH", owners[2]),
        ] {
            let start = text.find(written).unwrap();
            let name_start = start + written.find(name).unwrap();
            let symbol = binding(
                document,
                name,
                kind,
                &physical(receipt, file.id, bytes, name_start, name_start + name.len()),
                &physical(receipt, file.id, bytes, start, start + written.len()),
                parent,
            );
            owners.push(symbol);
        }
        assert_eq!(owners.len(), 6);
        assert_eq!(owners.iter().collect::<BTreeSet<_>>().len(), 6);
        assert!(!document.relations.iter().any(|edge| {
            matches!(
                edge.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            )
        }));
        assert_eq!(
            snapshot.metadata().provider_set_hash(),
            service
                .provider_set_hash(FirstSliceIndexMode::Structural)
                .unwrap()
        );
        (file.id, owners)
    }

    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, ORIGINAL).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    let (file, owners) = assert_generation(&service, &first, ORIGINAL);
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        first
    );
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/503"
    );
    assert_eq!(RESOLVER_BINARY_SEED, b"rootlight.first-slice.resolve/255");
    assert_eq!(DISCOVERY_MANIFEST_VERSION, "1.121");
    let grammar = first_slice_grammar_revision_hash().unwrap();
    let preceding_parser = hash_static_components(&[
        PARSER_PROVIDER_SET_SEED,
        TREE_SITTER_ADAPTER_VERSION.as_bytes(),
        TREE_SITTER_RUNTIME_VERSION.as_bytes(),
        b"rootlight.first-slice.treesitter-structural/414",
        grammar.as_bytes(),
    ])
    .unwrap();
    assert_ne!(
        first_slice_parser_provider_hash().unwrap(),
        preceding_parser
    );
    let preceding_provider = hash_static_components(&[
        PROVIDER_SET_SEED,
        preceding_parser.as_bytes(),
        DISCOVERY_MANIFEST_VERSION.as_bytes(),
        RESOLVER_PROVIDER_VERSION.as_bytes(),
        RESOLVER_BINARY_SEED,
        SEARCH_REVISION_SEED,
        INCREMENTAL_SCHEMA_VERSION.as_bytes(),
        DERIVED_PLAN_REVISION_SEED,
        LANGUAGE_DISPOSITION_PROVIDER_SEED,
        SOURCE_FILE_FALLBACK_PROVIDER_SEED,
        container_sources::REVISION,
    ])
    .unwrap();
    assert_ne!(first_slice_provider_set_hash().unwrap(), preceding_provider);
    let registry = GrammarRegistry::audited().unwrap();
    let descriptor = registry.get(GrammarFamily::TypeScript).unwrap();
    let preceding_native = hash_static_components(&[
        b"rootlight.first-slice.treesitter-structural/414",
        descriptor.language().as_str().as_bytes(),
        descriptor.grammar_version().as_bytes(),
        descriptor.grammar_source_sha256().as_bytes(),
        descriptor.parser_sha256().as_bytes(),
        descriptor
            .scanner_sha256()
            .unwrap_or("no-scanner")
            .as_bytes(),
    ])
    .unwrap();
    assert_ne!(grammar_binary_digest(descriptor).unwrap(), preceding_native);

    {
        let current = service.incremental_inputs.get(&first.generation).unwrap();
        let retained = service
            .structural_artifacts
            .generation(first.generation)
            .unwrap();
        assert_eq!(retained.len(), 1);
        let limits = PlanningLimits::default();
        let adapter_key = InputKey::AdapterVersion(
            derive_fact("incremental-provider", INCREMENTAL_PROVIDER_SEED).id(),
        );
        let grammar_key = InputKey::GrammarVersion(
            derive_fact("rootlight.first-slice.grammar-input", GRAMMAR_REVISION_SEED).id(),
        );
        assert_eq!(current.value(grammar_key), Some(grammar));
        assert_eq!(
            current.value(InputKey::FileContent(file)),
            Some(content_hash(ORIGINAL))
        );
        assert_eq!(
            current.value(adapter_key),
            Some(first_slice_parser_provider_hash().unwrap())
        );
        let keys = incremental_input_keys(current, current, &cancellation).unwrap();
        let passes = first_slice_passes().unwrap();
        let (nodes, edges) = first_slice_dependency_parts(
            first.repository,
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
        let graph =
            DependencyGraph::new(nodes, edges, &registry, graph_limits, &cancellation).unwrap();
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

        // These current facts carry a counterfactual 414 fingerprint solely to
        // test planning. No old query extraction or old executable ran here.
        let preceding = InputSnapshot::new(
            current.iter().map(|input| {
                if input.key() == adapter_key {
                    InputFingerprint::new(adapter_key, preceding_parser)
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
        let previous = summary(preceding);
        let plan = plan_invalidation(&previous, current, &graph, limits, &cancellation).unwrap();
        assert_eq!(
            plan.changes()
                .changes()
                .iter()
                .map(|input| input.key())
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
        assert_eq!(local_semantic_domains().iter().count(), 4);
        for domain in local_semantic_domains().iter() {
            assert!(
                plan.invalidated_nodes()
                    .any(|node| node == FactNode::new(file_analysis_unit(file), domain)),
                "{domain:?}"
            );
        }
    }

    fs::write(&path, EDITED).unwrap();
    let edited = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(edited.parent, Some(first.generation));
    assert_ne!(content_hash(EDITED), content_hash(ORIGINAL));
    assert_eq!(
        assert_generation(&service, &edited, EDITED),
        (file, owners.clone())
    );
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        edited
    );
    fs::write(&path, ORIGINAL).unwrap();
    let restored = service
        .index_repository(source.path(), &cancellation)
        .unwrap();
    assert_ne!(restored.generation, edited.generation);
    assert_eq!(restored.parent, Some(edited.generation));
    assert_eq!(
        assert_generation(&service, &restored, ORIGINAL),
        (file, owners.clone())
    );
    assert_eq!(
        service
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
    drop(service);
    fs::write(&path, b"changed after publication\n").unwrap();
    let mut reopened = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    for (receipt, physical) in [(&first, ORIGINAL), (&edited, EDITED), (&restored, ORIGINAL)] {
        assert_eq!(
            assert_generation(&reopened, receipt, physical),
            (file, owners.clone())
        );
    }
    fs::write(&path, ORIGINAL).unwrap();
    assert_eq!(
        reopened
            .index_repository(source.path(), &cancellation)
            .unwrap(),
        restored
    );
}

#[test]
fn typescript_named_class_expression_does_not_escape_final_service_resolution() {
    const PATH: &str = "src/core/util/env.ts";
    const ORIGINAL: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../rootlight-adapter-treesitter/tests/fixtures/typescript_named_class_expression/env.ts"
    ));
    assert_eq!(
        ANALYZER_BINARY_SEED,
        b"rootlight.first-slice.treesitter-structural/503"
    );
    assert_eq!(ORIGINAL.len(), 2854);
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == PATH)
            .unwrap();
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(ORIGINAL.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(ORIGINAL));
        let at = |start, end| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, start, end).unwrap(),
                content_hash(ORIGINAL),
                None,
            )
        };
        let whole = at(0, u64::try_from(ORIGINAL.len()).unwrap());
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, ORIGINAL);
        let modules: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Module && entity.canonical_name == PATH)
            .collect();
        assert_eq!(modules.len(), 1);
        assert_eq!(
            modules[0].container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        assert_eq!(modules[0].evidence.source.as_ref(), Some(&whole));
        let binding = |kind, name: &str, name_start, name_end, start, end| {
            let name_source = at(name_start, name_end);
            let declaration_source = at(start, end);
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition && site.source == name_source
                })
                .collect();
            assert_eq!(definitions.len(), 1, "one exact written {name} Definition");
            assert_eq!(
                definitions[0].syntactic_text_hash,
                content_hash(name.as_bytes())
            );
            assert_eq!(
                definitions[0].evidence.source.as_ref(),
                Some(&declaration_source)
            );
            let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
                panic!("written {name} Definition resolves to its own Entity")
            };
            let entities: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect();
            assert_eq!(entities.len(), 1);
            let entity = entities[0];
            assert_eq!(entity.kind, kind);
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.language, "typescript");
            assert_eq!(entity.repository, receipt.repository);
            assert_eq!(entity.generation, receipt.generation);
            assert_eq!(entity.evidence.source.as_ref(), Some(&declaration_source));
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                panic!("written {name} has a retained enclosing Entity")
            };
            assert_eq!(definitions[0].enclosing, Some(parent));
            let contains: Vec<_> = document
                .relations
                .iter()
                .filter(|relation| {
                    relation.predicate == RelationPredicate::Contains
                        && relation.subject == RelationEndpoint::Entity(parent)
                        && relation.object == RelationEndpoint::Entity(symbol)
                })
                .collect();
            assert_eq!(contains.len(), 1);
            assert_eq!(
                contains[0].evidence.source.as_ref(),
                Some(&declaration_source)
            );
            (symbol, parent)
        };
        let (class, _) = binding(EntityKind::Class, "Set", 2412, 2415, 2406, 2706);
        let (field, field_owner) = binding(EntityKind::Field, "set", 2444, 2447, 2444, 2494);
        assert_ne!(class, field);
        assert_eq!(field_owner, class);
        // Complete type ownership prevents an absent Class from masking name leakage.
        for (start, end) in [(2224, 2227), (2256, 2259), (2311, 2314)] {
            let source = at(start, end);
            assert_eq!(
                &ORIGINAL[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()],
                b"Set"
            );
            let references: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference && site.source == source)
                .collect();
            assert_eq!(
                references.len(),
                1,
                "one physical outside Reference at {start}"
            );
            let reference = references[0];
            assert_eq!(reference.repository, receipt.repository);
            assert_eq!(reference.generation, receipt.generation);
            assert_eq!(reference.file, file.id);
            assert_eq!(reference.syntactic_text_hash, content_hash(b"Set"));
            assert_eq!(reference.evidence.source.as_ref(), Some(&source));
            match &reference.target {
                OccurrenceTarget::Resolved { symbol } => {
                    assert_ne!(*symbol, class, "expression-local Class escaped at {start}");
                }
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, rootlight_ir::CoverageStatus::Complete);
                    assert!(
                        !symbols.contains(&class),
                        "expression-local Class escaped into Candidates at {start}"
                    );
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
        (class, field)
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, ORIGINAL).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let owners = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), owners);
    }
}

#[test]
fn typescript_codegen_object_property_keeps_its_type_alias_in_durable_service() {
    const PATH: &str = "src/compiler/codegen/index.ts";
    const ORIGINAL: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../rootlight-adapter-treesitter/tests/fixtures/typescript_object_type_properties/codegen-index.ts.fixture"
    ));
    assert_eq!(ORIGINAL.len(), 19_302);
    assert_eq!(
        ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
        668
    );
    assert_eq!(&ORIGINAL[1618..1631], b"CodegenResult");
    assert_eq!(&ORIGINAL[1639..1653], b"render: string");
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let files = doc
            .files
            .iter()
            .filter(|file| file.path == PATH)
            .collect::<Vec<_>>();
        assert_eq!(files.len(), 1);
        let file = files[0];
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(ORIGINAL.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(ORIGINAL));
        let at = |start, end| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, start, end).unwrap(),
                content_hash(ORIGINAL),
                None,
            )
        };
        let whole = at(0, u64::try_from(ORIGINAL.len()).unwrap());
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, ORIGINAL);
        let modules = doc
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Module && entity.canonical_name == PATH)
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1);
        assert_eq!(
            modules[0].container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        assert_eq!(modules[0].evidence.source.as_ref(), Some(&whole));
        let binding = |kind, name: &str, name_start, name_end, start, end| {
            let written = at(name_start, name_end);
            let declaration = at(start, end);
            assert_eq!(
                &ORIGINAL[usize::try_from(name_start).unwrap()..usize::try_from(name_end).unwrap()],
                name.as_bytes()
            );
            let definitions = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(definitions.len(), 1, "one exact {name} Definition");
            assert_eq!(
                definitions[0].syntactic_text_hash,
                content_hash(name.as_bytes())
            );
            // Structural service retains the native Definition's full declaration evidence.
            assert_eq!(
                definitions[0].evidence.source.as_ref(),
                Some(&declaration),
                "{kind:?} service Definition evidence"
            );
            let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
                panic!("written Definition resolves to its Entity")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            let entity = entities[0];
            assert_eq!(entity.kind, kind);
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.language, "typescript");
            assert_eq!(entity.repository, receipt.repository);
            assert_eq!(entity.generation, receipt.generation);
            assert_eq!(entity.evidence.source.as_ref(), Some(&declaration));
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                panic!("written declaration has an Entity owner")
            };
            assert_eq!(definitions[0].enclosing, Some(parent));
            let contains = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(contains.len(), 1);
            assert_eq!(contains[0].evidence.source.as_ref(), Some(&declaration));
            (symbol, parent)
        };
        // Existing source-owned declarations keep the property proof nonvacuous.
        let (alias, alias_owner) = binding(
            EntityKind::TypeAlias,
            "CodegenResult",
            1618,
            1631,
            1613,
            1690,
        );
        let (_, function_owner) = binding(EntityKind::Function, "generate", 1710, 1718, 1701, 2126);
        assert_eq!(alias_owner, modules[0].id);
        assert_eq!(function_owner, modules[0].id);
        let (field, field_owner) = binding(EntityKind::Field, "render", 1639, 1645, 1639, 1653);
        assert_eq!(field_owner, alias);
        assert_ne!(field, alias);
        (alias, field)
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, ORIGINAL).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_type_alias_properties_do_not_bind_unqualified_runtime_uses_in_service() {
    const PATH: &str = "src/unbound.ts";
    const TEXT: &str = "type A = { privateName: string }; privateName; privateName();\n";
    let original = TEXT.as_bytes();
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let files = doc
            .files
            .iter()
            .filter(|file| file.path == PATH)
            .collect::<Vec<_>>();
        assert_eq!(files.len(), 1);
        let file = files[0];
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(original.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(original));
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
                content_hash(original),
                None,
            )
        };
        let whole = at(0, original.len());
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, original);
        let modules = doc
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Module && entity.canonical_name == PATH)
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1);
        assert_eq!(
            modules[0].container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        assert_eq!(modules[0].evidence.source.as_ref(), Some(&whole));
        let binding = |name: &str, kind, start, declaration: &SourceRef| {
            let written = at(start, start + name.len());
            assert_eq!(&original[start..start + name.len()], name.as_bytes());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "exact source-owned {name} Definition");
            assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(
                sites[0].evidence.source.as_ref(),
                Some(declaration),
                "{kind:?} service Definition evidence"
            );
            let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                panic!("written Definition resolves")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            assert_eq!(entities[0].kind, kind);
            assert_eq!(entities[0].canonical_name, name);
            assert_eq!(entities[0].evidence.source.as_ref(), Some(declaration));
            let Some(rootlight_ir::ContainerRef::Entity(owner)) = entities[0].container else {
                panic!("written owner retained")
            };
            assert_eq!(sites[0].enclosing, Some(owner));
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(owner)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(declaration));
            (symbol, owner)
        };
        let (alias, module) = binding(
            "A",
            EntityKind::TypeAlias,
            TEXT.find('A').unwrap(),
            &at(0, TEXT.find(';').unwrap() + 1),
        );
        assert_eq!(module, modules[0].id);
        let field_start = TEXT.find("privateName: string").unwrap();
        let (field, owner) = binding(
            "privateName",
            EntityKind::Field,
            field_start,
            &at(field_start, field_start + "privateName: string".len()),
        );
        assert_eq!(owner, alias);
        let outside = [
            (
                OccurrenceRole::Reference,
                TEXT.find("; privateName;").unwrap() + 2,
            ),
            (
                OccurrenceRole::CallSite,
                TEXT.find("; privateName();").unwrap() + 2,
            ),
        ]
        .map(|(role, start)| {
            let written = at(start, start + "privateName".len());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "outside {role:?} remains observable");
            assert_eq!(sites[0].syntactic_text_hash, content_hash(b"privateName"));
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
            sites[0]
        });
        for site in outside {
            match &site.target {
                OccurrenceTarget::Resolved { symbol } => assert_ne!(
                    *symbol, field,
                    "type-only property cannot bind outside runtime use"
                ),
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, rootlight_ir::CoverageStatus::Complete);
                    assert!(
                        !symbols.contains(&field),
                        "type-only property cannot enter outside runtime candidates"
                    );
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
        (alias, field)
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, original).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_local_type_aliases_keep_lexical_type_uses_in_durable_service() {
    let outer = "type Outer = { value: string };";
    let local = "type Local = { privateName: string };";
    let test_shape = "type TestShape = {\r\n    id: string\r\n    template: string\r\n    data?: any\r\n    components?: any\r\n  }";
    let component_shape = "type ComponentShape = {\r\n    test: TestShape\r\n    test2: TestShape\r\n    test3: TestShape\r\n  }";
    let cases = [
        (
            "src/named.ts",
            format!(
                "const value = 1;\n{outer}\nfunction owner() {{ {local} return null as unknown as Local; }}\nvalue; privateName; let outside: Local;\n"
            ),
            vec![(
                "Local",
                local,
                vec![("privateName", "privateName: string")],
                vec!["as Local"],
                "outside: Local",
            )],
        ),
        (
            "test/describe.ts",
            format!(
                "describe('ref', () => {{\r\n  {test_shape}\r\n  {component_shape}\r\n  const components: ComponentShape = {{}};\r\n}});\r\nlet outsideTest: TestShape;\r\nlet outsideComponent: ComponentShape;\r\n"
            ),
            vec![
                (
                    "TestShape",
                    test_shape,
                    vec![
                        ("id", "id: string"),
                        ("template", "template: string"),
                        ("data", "data?: any"),
                        ("components", "components?: any"),
                    ],
                    vec!["test: TestShape", "test2: TestShape", "test3: TestShape"],
                    "outsideTest: TestShape",
                ),
                (
                    "ComponentShape",
                    component_shape,
                    vec![
                        ("test", "test: TestShape"),
                        ("test2", "test2: TestShape"),
                        ("test3", "test3: TestShape"),
                    ],
                    vec!["components: ComponentShape"],
                    "outsideComponent: ComponentShape",
                ),
            ],
        ),
    ];

    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let mut identities = Vec::new();
        let mut uses = Vec::new();
        for (path, text, aliases) in &cases {
            let path = *path;
            let text = text.as_str();
            let original = text.as_bytes();
            let files = doc
                .files
                .iter()
                .filter(|file| file.path == path)
                .collect::<Vec<_>>();
            assert_eq!(files.len(), 1);
            let file = files[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(original.len()).unwrap());
            assert_eq!(file.content_hash, content_hash(original));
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
                    content_hash(original),
                    None,
                )
            };
            let whole = at(0, original.len());
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, original);
            let modules = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(modules.len(), 1, "source-owned Module in {path}");
            assert_eq!(modules[0].canonical_name, path);
            assert_eq!(
                modules[0].container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            let owner = if path == "src/named.ts" {
                let start = text.find("function owner()").unwrap();
                let end = text.find("\nvalue;").unwrap();
                let owners = doc
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == EntityKind::Function
                            && entity.canonical_name == "owner"
                            && entity.evidence.source.as_ref() == Some(&at(start, end))
                    })
                    .collect::<Vec<_>>();
                assert_eq!(owners.len(), 1);
                assert_eq!(
                    owners[0].container,
                    Some(rootlight_ir::ContainerRef::Entity(modules[0].id))
                );
                owners[0].id
            } else {
                modules[0].id
            };
            let binding = |name: &str, kind, start, declaration: &SourceRef| {
                let written = at(start, start + name.len());
                assert_eq!(&original[start..start + name.len()], name.as_bytes());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1, "{path}: exact {name}/{kind:?} Definition");
                assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
                // Structural service preserves native full-declaration evidence and semantic parent context.
                assert_eq!(sites[0].evidence.source.as_ref(), Some(declaration));
                let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                    panic!("written Definition resolves: {path}/{name}")
                };
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                assert_eq!(entities[0].kind, kind);
                assert_eq!(entities[0].language, "typescript");
                assert_eq!(entities[0].canonical_name, name);
                assert_eq!(entities[0].evidence.source.as_ref(), Some(declaration));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = entities[0].container else {
                    panic!("source-owned declaration retains semantic parent")
                };
                assert_eq!(
                    sites[0].enclosing,
                    Some(parent),
                    "{path}/{name}/{kind:?} Structural Definition context"
                );
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].evidence.source.as_ref(), Some(declaration));
                (symbol, parent)
            };
            for &(name, declaration, ref fields, ref inside, outside) in aliases {
                let start = text.find(declaration).unwrap();
                let (alias, parent) = binding(
                    name,
                    EntityKind::TypeAlias,
                    start + declaration.find(name).unwrap(),
                    &at(start, start + declaration.len()),
                );
                assert_eq!(parent, owner, "{path}/{name} semantic owner");
                identities.push(alias);
                for &(field_name, property) in fields {
                    let start = start + declaration.find(property).unwrap();
                    let (field, parent) = binding(
                        field_name,
                        EntityKind::Field,
                        start,
                        &at(start, start + property.len()),
                    );
                    assert_eq!(parent, alias, "{path}/{name}.{field_name} is Alias-owned");
                    identities.push(field);
                }
                for &fragment in inside {
                    let start = text.find(fragment).unwrap() + fragment.rfind(name).unwrap();
                    uses.push((path, name, alias, at(start, start + name.len()), true));
                }
                let start = text.find(outside).unwrap() + outside.rfind(name).unwrap();
                uses.push((path, name, alias, at(start, start + name.len()), false));
            }
        }
        // Exact inside targets make an outside exclusion nonvacuous after persistence as well.
        let sites = uses
            .iter()
            .map(|(path, name, alias, written, inside)| {
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::TypeUse && site.source == *written)
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "{path}/{name}: observable TypeUse, inside={inside}"
                );
                assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(sites[0].evidence.source.as_ref(), Some(written));
                if *inside {
                    assert_eq!(
                        sites[0].target,
                        OccurrenceTarget::Candidates {
                            symbols: vec![*alias],
                            total_count: 1,
                            completeness: rootlight_ir::CoverageStatus::Complete,
                        },
                        "{path}/{name}: inside TypeUse retains exactly the local Alias candidate"
                    );
                }
                (sites[0], *alias, *inside)
            })
            .collect::<Vec<_>>();
        for (site, alias, inside) in sites {
            if inside {
                continue;
            }
            match &site.target {
                OccurrenceTarget::Resolved { symbol } => assert_ne!(
                    *symbol, alias,
                    "local Alias cannot bind an outside TypeUse in Structural service"
                ),
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, rootlight_ir::CoverageStatus::Complete);
                    assert!(
                        !symbols.contains(&alias),
                        "local Alias cannot enter outside TypeUse candidates"
                    );
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
        identities
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for (path, text, _) in &cases {
        let path = source.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text.as_bytes()).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_original_generic_parameters_remain_available_in_durable_service() {
    const SOURCES: [(&str, &[u8]); 2] = [
        (
            "types/v3-component-options.d.ts",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_generic_type_parameter_uses/v3-component-options.d.ts"
            ),
        ),
        (
            "types/v3-define-component.d.ts",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_generic_type_parameter_uses/v3-define-component.d.ts"
            ),
        ),
    ];
    let metadata: serde_json::Value = serde_json::from_slice(include_bytes!("../../../rootlight-adapter-treesitter/tests/fixtures/typescript_generic_type_parameter_uses/SOURCE.json")).unwrap();
    let range = |value: &serde_json::Value| {
        let values = value.as_array().unwrap();
        assert_eq!(values.len(), 2);
        (
            usize::try_from(values[0].as_u64().unwrap()).unwrap(),
            usize::try_from(values[1].as_u64().unwrap()).unwrap(),
        )
    };
    let kind = |value: &str| match value {
        "type_alias" => EntityKind::TypeAlias,
        "interface" => EntityKind::Interface,
        "function" => EntityKind::Function,
        _ => panic!("fixed original owner kind: {value}"),
    };
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let mut identities = Vec::new();
        let mut parameters = std::collections::BTreeSet::new();
        let mut expected = Vec::new();
        for (path, raw) in SOURCES {
            let info = metadata["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["path"].as_str() == Some(path))
                .unwrap();
            let files = doc
                .files
                .iter()
                .filter(|file| file.path == path)
                .collect::<Vec<_>>();
            assert_eq!(files.len(), 1);
            let file = files[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(raw.len()).unwrap());
            assert_eq!(file.byte_length, info["bytes"].as_u64().unwrap());
            assert_eq!(file.content_hash, content_hash(raw));
            let at = |selected: (usize, usize)| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(
                        file.id,
                        u64::try_from(selected.0).unwrap(),
                        u64::try_from(selected.1).unwrap(),
                    )
                    .unwrap(),
                    content_hash(raw),
                    None,
                )
            };
            let whole = at((0, raw.len()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, raw);
            let modules = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(modules.len(), 1);
            assert_eq!(modules[0].canonical_name, path);
            assert_eq!(
                modules[0].container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            let binding = |name: &str, kind, full, name_range, label: &str| {
                let written = at(name_range);
                assert_eq!(&raw[name_range.0..name_range.1], name.as_bytes());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1, "{path}: exact {name}/{kind:?} Definition");
                assert_eq!(sites[0].syntax_kind, label);
                assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(sites[0].evidence.source.as_ref(), Some(&at(full)));
                let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                    panic!("source-owned Definition resolves")
                };
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                assert_eq!(entities[0].kind, kind);
                assert_eq!(entities[0].canonical_name, name);
                assert_eq!(entities[0].evidence.source.as_ref(), Some(&at(full)));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = entities[0].container else {
                    panic!("source-owned Entity parent")
                };
                assert_eq!(sites[0].enclosing, Some(parent));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].evidence.source.as_ref(), Some(&at(full)));
                (symbol, parent)
            };
            for binder in info["binders"].as_array().unwrap() {
                let (owner, module) = binding(
                    binder["owner_name"].as_str().unwrap(),
                    kind(binder["owner_kind"].as_str().unwrap()),
                    range(&binder["owner_span"]),
                    range(&binder["owner_name_span"]),
                    binder["owner_definition_label"].as_str().unwrap(),
                );
                assert_eq!(module, modules[0].id);
                let (symbol, parent) = binding(
                    "Emits",
                    EntityKind::TypeParameter,
                    range(&binder["declaration_span"]),
                    range(&binder["name_span"]),
                    "typescript.type_identifier.definition",
                );
                assert_eq!(parent, owner);
                assert!(
                    parameters.insert(symbol),
                    "each physical generic binder has its own Entity"
                );
                identities.extend([owner, symbol]);
                for selected in binder["uses"].as_array().unwrap().iter().map(range) {
                    assert_eq!(&raw[selected.0..selected.1], b"Emits");
                    let sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::TypeUse && site.source == at(selected)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        sites.len(),
                        1,
                        "{path}: exact original TypeUse remains observable"
                    );
                    assert_eq!(sites[0].syntactic_text_hash, content_hash(b"Emits"));
                    assert_eq!(sites[0].evidence.source.as_ref(), Some(&at(selected)));
                    expected.push((path, sites[0].clone(), symbol));
                }
            }
        }
        assert_eq!(parameters.len(), 8);
        assert_eq!(identities.len(), 16);
        assert_eq!(expected.len(), 16);
        // Complete ownership and raw reads prevent an absent binder from masking lost availability.
        for (path, site, own) in expected {
            assert_eq!(
                site.target,
                OccurrenceTarget::Candidates {
                    symbols: vec![own],
                    total_count: 1,
                    completeness: rootlight_ir::CoverageStatus::Complete
                },
                "missing own generic TypeParameter availability in {path} after all16 uses/eight owned Definitions passed"
            );
            assert_eq!(site.confidence.get(), 399);
        }
        identities
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for (path, raw) in SOURCES {
        let path = source.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_intersection_binding_metadata_keeps_its_field_in_durable_service() {
    const PATH: &str = "packages/compiler-sfc/src/types.ts";
    const ORIGINAL: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_intersection_type_properties/types.ts"
    );
    assert_eq!(ORIGINAL.len(), 1_777);
    assert_eq!(
        ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
        69
    );
    assert_eq!(&ORIGINAL[1674..1689], b"BindingMetadata");
    assert_eq!(&ORIGINAL[1747..1772], b"__isScriptSetup?: boolean");
    assert_eq!(&ORIGINAL[1747..1762], b"__isScriptSetup");
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let files = doc
            .files
            .iter()
            .filter(|file| file.path == PATH)
            .collect::<Vec<_>>();
        assert_eq!(files.len(), 1);
        let file = files[0];
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, u64::try_from(ORIGINAL.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(ORIGINAL));
        let at = |start, end| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, start, end).unwrap(),
                content_hash(ORIGINAL),
                None,
            )
        };
        let whole = at(0, u64::try_from(ORIGINAL.len()).unwrap());
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, ORIGINAL);
        let modules = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module && entity.evidence.source.as_ref() == Some(&whole)
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1, "one exact whole-original Module");
        assert_eq!(modules[0].canonical_name, PATH);
        assert_eq!(
            modules[0].container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        let binding = |name: &str, kind, full, written: SourceRef, label: &str| {
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(
                sites.len(),
                1,
                "one exact written {kind:?} Definition for {name}"
            );
            assert_eq!(sites[0].syntax_kind, label);
            assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&full));
            let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                panic!("source-owned {kind:?} Definition resolves to its Entity")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            assert_eq!(entities[0].kind, kind);
            assert_eq!(entities[0].language, "typescript");
            assert_eq!(entities[0].canonical_name, name);
            assert_eq!(entities[0].evidence.source.as_ref(), Some(&full));
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = entities[0].container else {
                panic!("source-owned {kind:?} Entity retains its semantic owner")
            };
            assert_eq!(sites[0].enclosing, Some(parent));
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                edges.len(),
                1,
                "one source-owned Contains for {kind:?}/{name}"
            );
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&full));
            (symbol, parent)
        };
        let (alias, module) = binding(
            "BindingMetadata",
            EntityKind::TypeAlias,
            at(1669, 1775),
            at(1674, 1689),
            "typescript.type_identifier.definition",
        );
        assert_eq!(module, modules[0].id);
        // Complete Alias ownership prevents an absent owner from making the Field join vacuous.
        let (field, owner) = binding(
            "__isScriptSetup",
            EntityKind::Field,
            at(1747, 1772),
            at(1747, 1762),
            "typescript.type_alias.property_identifier.definition",
        );
        assert_eq!(owner, alias);
        (alias, field)
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, ORIGINAL).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_union_properties_keep_all_written_definitions_in_durable_service() {
    type WrittenProperty = (&'static str, (u64, u64), (u64, u64));

    struct Case {
        path: &'static str,
        raw: &'static [u8],
        byte_length: usize,
        crlf: usize,
        alias: &'static str,
        full: (u64, u64),
        name: (u64, u64),
        local: bool,
        parameter: Option<((u64, u64), (u64, u64))>,
        branches: &'static [(u64, u64)],
        properties: &'static [WrittenProperty],
    }
    let cases = [
        Case {
            path: "types/v3-define-async-component.d.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/types/v3-define-async-component.d.ts"
            ),
            byte_length: 685,
            crlf: 26,
            alias: "AsyncComponentResolveResult",
            full: (64, 146),
            name: (69, 96),
            local: false,
            parameter: Some(((97, 110), (97, 98))),
            branches: &[(118, 132)],
            properties: &[("default", (120, 130), (120, 127))],
        },
        Case {
            path: "types/options.d.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/types/options.d.ts"
            ),
            byte_length: 9418,
            crlf: 349,
            alias: "EsModule",
            full: (1017, 1054),
            name: (1022, 1030),
            local: false,
            parameter: Some(((1031, 1032), (1031, 1032))),
            branches: &[(1040, 1054)],
            properties: &[("default", (1042, 1052), (1042, 1049))],
        },
        Case {
            path: "packages/server-renderer/src/render-context.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/packages/server-renderer/src/render-context.ts"
            ),
            byte_length: 3982,
            crlf: 134,
            alias: "RenderState",
            full: (123, 625),
            name: (128, 139),
            local: false,
            parameter: None,
            branches: &[(147, 275), (281, 388), (394, 456), (462, 625)],
            properties: &[
                ("type", (156, 171), (156, 160)),
                ("rendered", (179, 195), (179, 187)),
                ("total", (203, 216), (203, 208)),
                ("children", (224, 246), (224, 232)),
                ("endTag", (254, 268), (254, 260)),
                ("type", (290, 306), (290, 294)),
                ("rendered", (314, 330), (314, 322)),
                ("total", (338, 351), (338, 343)),
                ("children", (359, 381), (359, 367)),
                ("type", (403, 420), (403, 407)),
                ("prevActive", (428, 449), (428, 438)),
                ("type", (471, 497), (471, 475)),
                ("buffer", (505, 526), (505, 511)),
                ("bufferIndex", (534, 553), (534, 545)),
                ("componentBuffer", (561, 599), (561, 576)),
                ("key", (607, 618), (607, 610)),
            ],
        },
        Case {
            path: "types/test/v3/reactivity-test.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/types/test/v3/reactivity-test.ts"
            ),
            byte_length: 9488,
            crlf: 397,
            alias: "Steps",
            full: (9195, 9237),
            name: (9200, 9205),
            local: true,
            parameter: None,
            branches: &[(9208, 9221), (9224, 9237)],
            properties: &[
                ("step", (9210, 9219), (9210, 9214)),
                ("step", (9226, 9235), (9226, 9230)),
            ],
        },
        Case {
            path: "types/test/v3/watch-test.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/types/test/v3/watch-test.ts"
            ),
            byte_length: 2360,
            crlf: 91,
            alias: "Steps",
            full: (2029, 2071),
            name: (2034, 2039),
            local: true,
            parameter: None,
            branches: &[(2042, 2055), (2058, 2071)],
            properties: &[
                ("step", (2044, 2053), (2044, 2048)),
                ("step", (2060, 2069), (2060, 2064)),
            ],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let mut case_files = Vec::new();
        let mut identities = Vec::new();
        for case in &cases {
            assert_eq!(case.raw.len(), case.byte_length, "{}", case.path);
            assert_eq!(
                case.raw.windows(2).filter(|pair| *pair == b"\r\n").count(),
                case.crlf
            );
            let files = doc
                .files
                .iter()
                .filter(|file| file.path == case.path)
                .collect::<Vec<_>>();
            assert_eq!(files.len(), 1, "one whole original {}", case.path);
            let file = files[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(case.raw.len()).unwrap());
            assert_eq!(file.content_hash, content_hash(case.raw));
            let at = |span: (u64, u64)| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, span.0, span.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let whole = at((0, u64::try_from(case.raw.len()).unwrap()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, case.raw);
            let modules = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(modules.len(), 1, "whole-original Module for {}", case.path);
            assert_eq!(modules[0].canonical_name, case.path);
            assert_eq!(
                modules[0].container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            let definition =
                |name: &str, kind, full: SourceRef, written: SourceRef, label: &str, parent| {
                    let sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        sites.len(),
                        1,
                        "source-owned {kind:?} prerequisite {name} in {}",
                        case.path
                    );
                    assert_eq!(sites[0].syntax_kind, label);
                    assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
                    assert_eq!(sites[0].evidence.source.as_ref(), Some(&full));
                    let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                        panic!("written {kind:?} Definition must resolve to its own Entity")
                    };
                    let entities = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == symbol)
                        .collect::<Vec<_>>();
                    assert_eq!(entities.len(), 1);
                    assert_eq!(entities[0].kind, kind);
                    assert_eq!(entities[0].language, "typescript");
                    assert_eq!(entities[0].canonical_name, name);
                    assert_eq!(entities[0].evidence.source.as_ref(), Some(&full));
                    assert_eq!(
                        entities[0].container,
                        Some(rootlight_ir::ContainerRef::Entity(parent))
                    );
                    assert_eq!(sites[0].enclosing, Some(parent));
                    assert_eq!(
                        doc.relations
                            .iter()
                            .filter(|edge| edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(parent)
                                && edge.object == RelationEndpoint::Entity(symbol)
                                && edge.evidence.source.as_ref() == Some(&full))
                            .count(),
                        1
                    );
                    symbol
                };
            let alias_label = if case.local {
                "typescript.local_type_alias.type_identifier.definition"
            } else {
                "typescript.type_identifier.definition"
            };
            assert_eq!(
                &case.raw
                    [usize::try_from(case.name.0).unwrap()..usize::try_from(case.name.1).unwrap()],
                case.alias.as_bytes()
            );
            let alias = definition(
                case.alias,
                EntityKind::TypeAlias,
                at(case.full),
                at(case.name),
                alias_label,
                modules[0].id,
            );
            identities.push(alias);
            if let Some((full, name)) = case.parameter {
                assert_eq!(
                    &case.raw[usize::try_from(name.0).unwrap()..usize::try_from(name.1).unwrap()],
                    b"T"
                );
                identities.push(definition(
                    "T",
                    EntityKind::TypeParameter,
                    at(full),
                    at(name),
                    "typescript.type_identifier.definition",
                    alias,
                ));
            }
            case_files.push(file.id);
        }
        assert_eq!(
            identities.len(),
            7,
            "all five Alias owners and both own generic binders"
        );
        // A missing Alias or binder must not make the written Field inventory vacuous.
        let mut field_ids = std::collections::BTreeSet::new();
        let mut definition_ids = std::collections::BTreeSet::new();
        let mut contains_ids = std::collections::BTreeSet::new();
        for (case, &file) in cases.iter().zip(&case_files) {
            let at = |span: (u64, u64)| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file, span.0, span.1).unwrap(),
                    content_hash(case.raw),
                    None,
                )
            };
            let mut reads = Vec::new();
            let mut branch_reads = Vec::new();
            let mut branches = Vec::new();
            for &span in case.branches {
                let source = at(span);
                assert_eq!(case.raw[usize::try_from(span.0).unwrap()], b'{');
                assert_eq!(case.raw[usize::try_from(span.1 - 1).unwrap()], b'}');
                let shapes = doc
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == EntityKind::Struct
                            && entity.canonical_name == "<type-literal>"
                            && entity.evidence.source.as_ref() == Some(&source)
                    })
                    .collect::<Vec<_>>();
                let [shape] = shapes.as_slice() else {
                    panic!("one written union branch at {span:?} in {}", case.path);
                };
                assert_eq!(
                    shape.container,
                    Some(rootlight_ir::ContainerRef::File(file))
                );
                assert!(shape.flags.contains(&rootlight_ir::EntityFlag::Synthetic));
                branches.push((span, shape.id));
                identities.push(shape.id);
                branch_reads.push(source);
            }
            for &(name, full_span, name_span) in case.properties {
                let matching = branches
                    .iter()
                    .filter(|(span, _)| span.0 < full_span.0 && full_span.1 < span.1)
                    .collect::<Vec<_>>();
                let [(_, owner)] = matching.as_slice() else {
                    panic!("one authored branch encloses {name} in {}", case.path);
                };
                let owner = *owner;
                let full = at(full_span);
                let written = at(name_span);
                assert_eq!(
                    &case.raw[usize::try_from(name_span.0).unwrap()
                        ..usize::try_from(name_span.1).unwrap()],
                    name.as_bytes()
                );
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "one written union Field Definition for {name} in {}",
                    case.path
                );
                let site = sites[0];
                assert_eq!(
                    site.syntax_kind,
                    "typescript.source_shape.property_identifier.definition"
                );
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(owner));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("a written Field Definition resolves to its own Entity")
                };
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                assert_eq!(entities[0].kind, EntityKind::Field);
                assert_eq!(entities[0].language, "typescript");
                assert_eq!(entities[0].canonical_name, name);
                assert_eq!(entities[0].evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entities[0].container,
                    Some(rootlight_ir::ContainerRef::Entity(owner))
                );
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(owner)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    edges.len(),
                    1,
                    "native Contains keeps this exact written declaration"
                );
                assert!(definition_ids.insert(site.id));
                assert!(contains_ids.insert(edges[0].id));
                assert!(
                    field_ids.insert(symbol),
                    "each written union alternative owns its Field for {name}"
                );
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(&explain.data.entity, entities[0]);
                let definitions = explain
                    .data
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition)
                    .collect::<Vec<_>>();
                assert_eq!(definitions, [site], "exact public Definition for {name}");
                let contains = explain
                    .data
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(owner)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(contains, edges, "exact public Contains evidence for {name}");
                reads.extend([written, full]);
            }
            for requested in [reads, branch_reads] {
                let read = service
                    .source_read_with_options_and_budget(
                        receipt.generation,
                        requested.clone(),
                        SourceReadOptions::new()
                            .with_encoding(SourceEncoding::Bytes)
                            .with_context_lines_before(0)
                            .with_context_lines_after(0),
                        FirstSliceBudget::default(),
                        &deadline(),
                    )
                    .unwrap();
                assert!(read.data.execution.is_complete());
                assert_eq!(read.data.chunks.len(), requested.len());
                for (chunk, reference) in read.data.chunks.iter().zip(&requested) {
                    assert_eq!(&chunk.reference, reference);
                    let span = reference.span();
                    assert_eq!(
                        chunk.bytes,
                        case.raw[usize::try_from(span.start_byte()).unwrap()
                            ..usize::try_from(span.end_byte()).unwrap()]
                    );
                }
            }
        }
        assert_eq!(field_ids.len(), 22, "one Field per written union property");
        assert_eq!(
            definition_ids.len(),
            22,
            "every written ordinary union property"
        );
        assert_eq!(contains_ids.len(), 22, "native per-site ownership evidence");
        assert_eq!(
            identities.len(),
            17,
            "aliases, generic binders and ten branches"
        );
        (identities, field_ids, definition_ids, contains_ids)
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for case in &cases {
        let path = source.path().join(case.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, case.raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_nested_interface_properties_keep_outer_field_owners_in_durable_service() {
    type WrittenDeclaration = (&'static str, (u64, u64), (u64, u64));
    type SourceFixture = (&'static str, &'static [u8], usize, usize);
    struct Group {
        source: usize,
        interface: WrittenDeclaration,
        outer: WrittenDeclaration,
        inner: &'static [WrittenDeclaration],
    }
    let sources: &[SourceFixture] = &[
        (
            "src/types/vnode.ts",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_interface_properties/src/types/vnode.ts"
            ),
            2794,
            127,
        ),
        (
            "packages/template-compiler/types/index.d.ts",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_interface_properties/packages/template-compiler/types/index.d.ts"
            ),
            5430,
            247,
        ),
        (
            "types/options.d.ts",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_interface_properties/types/options.d.ts"
            ),
            9418,
            349,
        ),
        (
            "types/test/v3/define-component-test.tsx",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_interface_properties/types/test/v3/define-component-test.tsx"
            ),
            31512,
            1227,
        ),
        (
            "types/vnode.d.ts",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_interface_properties/types/vnode.d.ts"
            ),
            2897,
            117,
        ),
    ];
    let groups = [
        Group {
            source: 0,
            interface: ("VNodeData", (1561, 2466), (1571, 1580)),
            outer: ("inlineTemplate", (2192, 2275), (2192, 2206)),
            inner: &[
                ("render", (2216, 2232), (2216, 2222)),
                ("staticRenderFns", (2238, 2270), (2238, 2253)),
            ],
        },
        Group {
            source: 0,
            interface: ("VNodeData", (1561, 2466), (1571, 1580)),
            outer: ("model", (2385, 2439), (2385, 2390)),
            inner: &[
                ("value", (2400, 2410), (2400, 2405)),
                ("callback", (2416, 2434), (2416, 2424)),
            ],
        },
        Group {
            source: 1,
            interface: ("ASTElement", (2147, 3667), (2157, 2167)),
            outer: ("model", (3335, 3414), (3335, 3340)),
            inner: &[
                ("value", (3350, 3363), (3350, 3355)),
                ("callback", (3369, 3385), (3369, 3377)),
                ("expression", (3391, 3409), (3391, 3401)),
            ],
        },
        Group {
            source: 2,
            interface: ("ComponentOptions", (4638, 6977), (4648, 4664)),
            outer: ("model", (6568, 6621), (6568, 6573)),
            inner: &[
                ("prop", (6583, 6596), (6583, 6587)),
                ("event", (6602, 6616), (6602, 6607)),
            ],
        },
        Group {
            source: 2,
            interface: ("FunctionalComponentOptions", (6988, 7364), (6998, 7024)),
            outer: ("model", (7133, 7186), (7133, 7138)),
            inner: &[
                ("prop", (7148, 7161), (7148, 7152)),
                ("event", (7167, 7181), (7167, 7172)),
            ],
        },
        Group {
            source: 3,
            interface: ("ExpectedProps", (493, 1334), (503, 516)),
            outer: ("dd", (773, 785), (773, 775)),
            inner: &[("n", (779, 783), (779, 780))],
        },
        Group {
            source: 4,
            interface: ("VNodeData", (1952, 2660), (1962, 1971)),
            outer: ("inlineTemplate", (2523, 2601), (2523, 2537)),
            inner: &[
                ("render", (2547, 2563), (2547, 2553)),
                ("staticRenderFns", (2569, 2596), (2569, 2584)),
            ],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let mut files = Vec::new();
        let mut modules = Vec::new();
        let mut total_bytes = 0;
        for &(path, raw, length, crlf) in sources {
            assert_eq!(raw.len(), length, "whole original {path}");
            assert_eq!(raw.windows(2).filter(|pair| *pair == b"\r\n").count(), crlf);
            total_bytes += length;
            let records = doc
                .files
                .iter()
                .filter(|file| file.path == path)
                .collect::<Vec<_>>();
            assert_eq!(records.len(), 1);
            let file = records[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(length).unwrap());
            assert_eq!(file.content_hash, content_hash(raw));
            let whole = SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, 0, u64::try_from(length).unwrap()).unwrap(),
                file.content_hash,
                None,
            );
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, raw);
            let owned = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(owned.len(), 1, "whole-original Module for {path}");
            assert_eq!(owned[0].canonical_name, path);
            assert_eq!(
                owned[0].container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            files.push(file.id);
            modules.push(owned[0].id);
        }
        assert_eq!(files.len(), 5);
        assert_eq!(total_bytes, 52_051);
        let at = |source: usize, range: (u64, u64)| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(files[source], range.0, range.1).unwrap(),
                content_hash(sources[source].1),
                None,
            )
        };
        let binding =
            |source: usize, name: &str, kind, full_span, name_span, parent, label: Option<&str>| {
                let full = at(source, full_span);
                let written = at(source, name_span);
                let raw = sources[source].1;
                assert_eq!(
                    &raw[usize::try_from(name_span.0).unwrap()
                        ..usize::try_from(name_span.1).unwrap()],
                    name.as_bytes()
                );
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "one exact written {kind:?} Definition for {name} in {}",
                    sources[source].0
                );
                let site = sites[0];
                if let Some(label) = label {
                    assert_eq!(site.syntax_kind, label);
                }
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(parent));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("a written {kind:?} Definition resolves to its own Entity")
                };
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                let entity = entities[0];
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    edges.len(),
                    1,
                    "native Contains keeps exact {kind:?}/{name} source"
                );
                (symbol, site.id, edges[0].id)
            };
        let mut interfaces = std::collections::BTreeSet::new();
        let mut outer_ids = std::collections::BTreeSet::new();
        let mut owners = Vec::new();
        for group in &groups {
            let interface = binding(
                group.source,
                group.interface.0,
                EntityKind::Interface,
                group.interface.1,
                group.interface.2,
                modules[group.source],
                Some("typescript.type_identifier.definition"),
            )
            .0;
            let outer = binding(
                group.source,
                group.outer.0,
                EntityKind::Field,
                group.outer.1,
                group.outer.2,
                interface,
                Some("typescript.property_identifier.definition"),
            )
            .0;
            interfaces.insert(interface);
            assert!(
                outer_ids.insert(outer),
                "seven distinct actual outer Field owners"
            );
            owners.push(outer);
        }
        assert_eq!(interfaces.len(), 6);
        assert_eq!(outer_ids.len(), 7);
        // Existing source-owned outer Fields prevent an absent owner from masking wrong containment.
        let mut inner_ids = std::collections::BTreeSet::new();
        let mut definition_ids = std::collections::BTreeSet::new();
        let mut contains_ids = std::collections::BTreeSet::new();
        for (group, &outer) in groups.iter().zip(&owners) {
            let raw = sources[group.source].1;
            let mut references = Vec::new();
            for &(name, full_span, name_span) in group.inner {
                let (symbol, definition, relation) = binding(
                    group.source,
                    name,
                    EntityKind::Field,
                    full_span,
                    name_span,
                    outer,
                    None,
                );
                assert!(
                    inner_ids.insert(symbol),
                    "same names under different outer Fields stay distinct"
                );
                assert!(definition_ids.insert(definition));
                assert!(contains_ids.insert(relation));
                let full = at(group.source, full_span);
                let written = at(group.source, name_span);
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(explain.data.entity.id, symbol);
                assert_eq!(explain.data.entity.kind, EntityKind::Field);
                assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    explain.data.entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(outer))
                );
                let definitions = explain
                    .data
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition)
                    .collect::<Vec<_>>();
                assert_eq!(definitions.len(), 1);
                assert_eq!(definitions[0].id, definition);
                assert_eq!(definitions[0].source, written);
                assert_eq!(definitions[0].evidence.source.as_ref(), Some(&full));
                assert_eq!(definitions[0].target, OccurrenceTarget::Resolved { symbol });
                assert_eq!(definitions[0].enclosing, Some(outer));
                let edges = explain
                    .data
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(outer)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].id, relation);
                assert_eq!(edges[0].evidence.source.as_ref(), Some(&full));
                references.extend([written, full]);
            }
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    references.clone(),
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), references.len());
            for (chunk, reference) in read.data.chunks.iter().zip(&references) {
                assert_eq!(&chunk.reference, reference);
                let span = reference.span();
                assert_eq!(
                    chunk.bytes,
                    raw[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()]
                );
            }
        }
        assert_eq!(inner_ids.len(), 14);
        assert_eq!(definition_ids.len(), 14);
        assert_eq!(contains_ids.len(), 14);
        assert!(inner_ids.is_disjoint(&outer_ids));
        (
            interfaces,
            outer_ids,
            inner_ids,
            definition_ids,
            contains_ids,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for &(name, raw, _, _) in sources {
        let path = source.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}
#[test]
fn typescript_nested_class_properties_keep_refs_owner_in_durable_service() {
    type WrittenDeclaration = (&'static str, (u64, u64), (u64, u64));
    const PATH: &str = "types/test/vue-test.ts";
    const RAW: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_class_properties/types/test/vue-test.ts"
    );
    let properties: &[WrittenDeclaration] = &[
        ("vue", (499, 507), (499, 502)),
        ("element", (513, 538), (513, 520)),
        ("vues", (544, 555), (544, 548)),
        ("elements", (561, 589), (561, 569)),
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        assert_eq!(
            RAW.len(),
            5871,
            "the complete unchanged original is required"
        );
        assert_eq!(RAW.windows(2).filter(|pair| *pair == b"\r\n").count(), 285);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let records = doc
            .files
            .iter()
            .filter(|file| file.path == PATH)
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 1);
        let file = records[0];
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, 5871);
        assert_eq!(file.content_hash, content_hash(RAW));
        let at = |range: (u64, u64)| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, range.0, range.1).unwrap(),
                file.content_hash,
                None,
            )
        };
        let whole = at((0, 5871));
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, RAW);
        let modules = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module && entity.evidence.source.as_ref() == Some(&whole)
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1, "whole-original Module");
        let module = modules[0];
        assert_eq!(module.canonical_name, PATH);
        assert_eq!(
            module.container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        let binding = |name: &str, kind, full_span, name_span, parent, label: Option<&str>| {
            let full = at(full_span);
            let written = at(name_span);
            assert_eq!(
                &RAW[usize::try_from(name_span.0).unwrap()..usize::try_from(name_span.1).unwrap()],
                name.as_bytes(),
            );
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(
                sites.len(),
                1,
                "one exact written {kind:?} Definition for {name} in {PATH}"
            );
            let site = sites[0];
            if let Some(label) = label {
                assert_eq!(site.syntax_kind, label);
            }
            assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(site.evidence.source.as_ref(), Some(&full));
            assert_eq!(site.enclosing, Some(parent));
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("a written {kind:?} Definition resolves to its own Entity")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            let entity = entities[0];
            assert_eq!(entity.kind, kind);
            assert_eq!(entity.language, "typescript");
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.evidence.source.as_ref(), Some(&full));
            assert_eq!(
                entity.container,
                Some(rootlight_ir::ContainerRef::Entity(parent))
            );
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&full)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                edges.len(),
                1,
                "native Contains keeps exact {kind:?}/{name} source"
            );
            (symbol, site.id, edges[0].id)
        };
        let class = binding(
            "Test",
            EntityKind::Class,
            (105, 2818),
            (111, 115),
            module.id,
            Some("typescript.type_identifier.definition"),
        )
        .0;
        let outer = binding(
            "$refs",
            EntityKind::Field,
            (484, 594),
            (484, 489),
            class,
            Some("typescript.property_identifier.definition"),
        )
        .0;
        assert_ne!(class, outer);
        // Complete Class and outer Field ownership prevents a missing owner from masking inner-field loss.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(name, full_span, name_span) in properties {
            let (symbol, definition, relation) =
                binding(name, EntityKind::Field, full_span, name_span, outer, None);
            assert!(fields.insert(symbol));
            assert!(definitions.insert(definition));
            assert!(relations.insert(relation));
            assert_ne!(symbol, class);
            assert_ne!(symbol, outer);
            let full = at(full_span);
            let written = at(name_span);
            let explain = service
                .symbol_explain(receipt.generation, symbol, &deadline())
                .unwrap();
            assert!(explain.data.execution.is_complete());
            assert_eq!(explain.data.entity.id, symbol);
            assert_eq!(explain.data.entity.kind, EntityKind::Field);
            assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
            assert_eq!(
                explain.data.entity.container,
                Some(rootlight_ir::ContainerRef::Entity(outer))
            );
            let sites = explain
                .data
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].id, definition);
            assert_eq!(sites[0].source, written);
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&full));
            assert_eq!(sites[0].target, OccurrenceTarget::Resolved { symbol });
            assert_eq!(sites[0].enclosing, Some(outer));
            let edges = explain
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(outer)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].id, relation);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&full));
            references.extend([written, full]);
        }
        assert_eq!(fields.len(), 4);
        assert_eq!(definitions.len(), 4);
        assert_eq!(relations.len(), 4);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 8);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            let span = reference.span();
            assert_eq!(
                chunk.bytes,
                RAW[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
            );
        }
        (class, outer, fields, definitions, relations)
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, RAW).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}
#[test]
fn typescript_nested_alias_properties_keep_model_owners_in_durable_service() {
    type WrittenDeclaration = (&'static str, (u64, u64), (u64, u64));
    type SourceFixture = (&'static str, &'static [u8], usize, usize);
    struct Group {
        source: usize,
        alias: WrittenDeclaration,
        outer: WrittenDeclaration,
        inner: &'static [WrittenDeclaration],
    }
    let sources: &[SourceFixture] = &[
        (
            "src/types/options.ts",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_alias_properties/src/types/options.ts"
            ),
            2714,
            114,
        ),
        (
            "src/types/compiler.ts",
            include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_alias_properties/src/types/compiler.ts"
            ),
            5859,
            207,
        ),
    ];
    let groups = [
        Group {
            source: 0,
            alias: ("ComponentOptions", (404, 2557), (409, 425)),
            outer: ("model", (2018, 2071), (2018, 2023)),
            inner: &[
                ("prop", (2033, 2046), (2033, 2037)),
                ("event", (2052, 2066), (2052, 2057)),
            ],
        },
        Group {
            source: 1,
            alias: ("ASTElement", (3806, 5436), (3811, 3821)),
            outer: ("model", (5110, 5189), (5110, 5115)),
            inner: &[
                ("value", (5125, 5138), (5125, 5130)),
                ("callback", (5144, 5160), (5144, 5152)),
                ("expression", (5166, 5184), (5166, 5176)),
            ],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let mut files = Vec::new();
        let mut modules = Vec::new();
        let mut total_bytes = 0;
        for &(path, raw, length, crlf) in sources {
            assert_eq!(raw.len(), length, "whole original {path}");
            assert_eq!(raw.windows(2).filter(|pair| *pair == b"\r\n").count(), crlf);
            total_bytes += length;
            let records = doc
                .files
                .iter()
                .filter(|file| file.path == path)
                .collect::<Vec<_>>();
            assert_eq!(records.len(), 1);
            let file = records[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(length).unwrap());
            assert_eq!(file.content_hash, content_hash(raw));
            let whole = SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, 0, u64::try_from(length).unwrap()).unwrap(),
                file.content_hash,
                None,
            );
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, raw);
            let owned = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(owned.len(), 1, "whole-original Module for {path}");
            assert_eq!(owned[0].canonical_name, path);
            assert_eq!(
                owned[0].container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            files.push(file.id);
            modules.push(owned[0].id);
        }
        assert_eq!(files.len(), 2);
        assert_eq!(total_bytes, 8573);
        let at = |source: usize, range: (u64, u64)| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(files[source], range.0, range.1).unwrap(),
                content_hash(sources[source].1),
                None,
            )
        };
        let binding =
            |source: usize, name: &str, kind, full_span, name_span, parent, label: Option<&str>| {
                let full = at(source, full_span);
                let written = at(source, name_span);
                let raw = sources[source].1;
                assert_eq!(
                    &raw[usize::try_from(name_span.0).unwrap()
                        ..usize::try_from(name_span.1).unwrap()],
                    name.as_bytes()
                );
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "one exact written {kind:?} Definition for {name} in {}",
                    sources[source].0
                );
                let site = sites[0];
                if let Some(label) = label {
                    assert_eq!(site.syntax_kind, label);
                }
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(parent));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("a written {kind:?} Definition resolves to its own Entity")
                };
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                let entity = entities[0];
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    edges.len(),
                    1,
                    "native Contains keeps exact {kind:?}/{name} source"
                );
                (symbol, site.id, edges[0].id)
            };
        let mut aliases = std::collections::BTreeSet::new();
        let mut outer_ids = std::collections::BTreeSet::new();
        let mut owners = Vec::new();
        for group in &groups {
            let alias = binding(
                group.source,
                group.alias.0,
                EntityKind::TypeAlias,
                group.alias.1,
                group.alias.2,
                modules[group.source],
                Some("typescript.type_identifier.definition"),
            )
            .0;
            let outer = binding(
                group.source,
                group.outer.0,
                EntityKind::Field,
                group.outer.1,
                group.outer.2,
                alias,
                Some("typescript.type_alias.property_identifier.definition"),
            )
            .0;
            aliases.insert(alias);
            assert!(
                outer_ids.insert(outer),
                "two distinct actual outer Field owners"
            );
            owners.push(outer);
        }
        assert_eq!(aliases.len(), 2);
        assert_eq!(outer_ids.len(), 2);
        // Existing source-owned outer Fields prevent an absent owner from masking wrong containment.
        let mut inner_ids = std::collections::BTreeSet::new();
        let mut definition_ids = std::collections::BTreeSet::new();
        let mut contains_ids = std::collections::BTreeSet::new();
        let mut raw_reference_count = 0;
        for (group, &outer) in groups.iter().zip(&owners) {
            let raw = sources[group.source].1;
            let mut references = Vec::new();
            for &(name, full_span, name_span) in group.inner {
                let (symbol, definition, relation) = binding(
                    group.source,
                    name,
                    EntityKind::Field,
                    full_span,
                    name_span,
                    outer,
                    None,
                );
                assert!(
                    inner_ids.insert(symbol),
                    "same names under different outer Fields stay distinct"
                );
                assert!(definition_ids.insert(definition));
                assert!(contains_ids.insert(relation));
                let full = at(group.source, full_span);
                let written = at(group.source, name_span);
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(explain.data.entity.id, symbol);
                assert_eq!(explain.data.entity.kind, EntityKind::Field);
                assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    explain.data.entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(outer))
                );
                let definitions = explain
                    .data
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition)
                    .collect::<Vec<_>>();
                assert_eq!(definitions.len(), 1);
                assert_eq!(definitions[0].id, definition);
                assert_eq!(definitions[0].source, written);
                assert_eq!(definitions[0].evidence.source.as_ref(), Some(&full));
                assert_eq!(definitions[0].target, OccurrenceTarget::Resolved { symbol });
                assert_eq!(definitions[0].enclosing, Some(outer));
                let edges = explain
                    .data
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(outer)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].id, relation);
                assert_eq!(edges[0].evidence.source.as_ref(), Some(&full));
                references.extend([written, full]);
            }
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    references.clone(),
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), references.len());
            raw_reference_count += read.data.chunks.len();
            for (chunk, reference) in read.data.chunks.iter().zip(&references) {
                assert_eq!(&chunk.reference, reference);
                let span = reference.span();
                assert_eq!(
                    chunk.bytes,
                    raw[usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()]
                );
            }
        }
        assert_eq!(raw_reference_count, 10);
        assert_eq!(inner_ids.len(), 5);
        assert_eq!(definition_ids.len(), 5);
        assert_eq!(contains_ids.len(), 5);
        assert!(inner_ids.is_disjoint(&outer_ids));
        (aliases, outer_ids, inner_ids, definition_ids, contains_ids)
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for &(name, raw, _, _) in sources {
        let path = source.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_interface_array_properties_keep_outer_fields_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenDeclaration = (&'static str, ByteRange, ByteRange);
    type WrittenProperty = (usize, WrittenDeclaration);
    const PATH: &str = "packages/template-compiler/types/index.d.ts";
    const RAW: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_interface_array_properties/packages/template-compiler/types/index.d.ts"
    );
    let outer_properties: &[WrittenDeclaration] = &[
        ("attrsList", (2199, 2240), (2199, 2208)),
        ("attrs", (2500, 2538), (2500, 2505)),
        ("props", (2542, 2583), (2542, 2547)),
    ];
    let properties: &[WrittenProperty] = &[
        (0, ("name", (2212, 2224), (2212, 2216))),
        (0, ("value", (2226, 2236), (2226, 2231))),
        (1, ("name", (2510, 2522), (2510, 2514))),
        (1, ("value", (2524, 2534), (2524, 2529))),
        (2, ("name", (2552, 2564), (2552, 2556))),
        (2, ("value", (2566, 2579), (2566, 2571))),
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        assert_eq!(
            RAW.len(),
            5430,
            "the complete unchanged original is required"
        );
        assert_eq!(RAW.windows(2).filter(|pair| *pair == b"\r\n").count(), 247);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let records = doc
            .files
            .iter()
            .filter(|file| file.path == PATH)
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 1);
        let file = records[0];
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, 5430);
        assert_eq!(file.content_hash, content_hash(RAW));
        let at = |range: (u64, u64)| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, range.0, range.1).unwrap(),
                file.content_hash,
                None,
            )
        };
        let whole = at((0, 5430));
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, RAW);
        let modules = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module && entity.evidence.source.as_ref() == Some(&whole)
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1, "whole-original Module");
        let module = modules[0];
        assert_eq!(module.canonical_name, PATH);
        assert_eq!(
            module.container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        let binding = |name: &str, kind, full_span, name_span, parent, label: Option<&str>| {
            let full = at(full_span);
            let written = at(name_span);
            assert_eq!(
                &RAW[usize::try_from(name_span.0).unwrap()..usize::try_from(name_span.1).unwrap()],
                name.as_bytes(),
            );
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(
                sites.len(),
                1,
                "one exact written {kind:?} Definition for {name} in {PATH}"
            );
            let site = sites[0];
            if let Some(label) = label {
                assert_eq!(site.syntax_kind, label);
            }
            assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(site.evidence.source.as_ref(), Some(&full));
            assert_eq!(site.enclosing, Some(parent));
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("a written {kind:?} Definition resolves to its own Entity")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            let entity = entities[0];
            assert_eq!(entity.kind, kind);
            assert_eq!(entity.language, "typescript");
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.evidence.source.as_ref(), Some(&full));
            assert_eq!(
                entity.container,
                Some(rootlight_ir::ContainerRef::Entity(parent))
            );
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&full)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                edges.len(),
                1,
                "native Contains keeps exact {kind:?}/{name} source"
            );
            (symbol, site.id, edges[0].id)
        };
        let interface = binding(
            "ASTElement",
            EntityKind::Interface,
            (2147, 3667),
            (2157, 2167),
            module.id,
            Some("typescript.type_identifier.definition"),
        )
        .0;
        let mut outer_ids = Vec::new();
        let mut outer_fields = std::collections::BTreeSet::new();
        for &(name, full_span, name_span) in outer_properties {
            let outer = binding(
                name,
                EntityKind::Field,
                full_span,
                name_span,
                interface,
                Some("typescript.property_identifier.definition"),
            )
            .0;
            assert!(outer_fields.insert(outer));
            assert_ne!(outer, interface);
            outer_ids.push(outer);
        }
        assert_eq!(outer_fields.len(), 3);
        // Complete Interface and outer Field ownership prevents an absent owner from masking element-field loss.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(owner_index, (name, full_span, name_span)) in properties {
            let outer = outer_ids[owner_index];
            let (symbol, definition, relation) =
                binding(name, EntityKind::Field, full_span, name_span, outer, None);
            assert!(fields.insert(symbol));
            assert!(definitions.insert(definition));
            assert!(relations.insert(relation));
            assert_ne!(symbol, interface);
            assert!(!outer_fields.contains(&symbol));
            let full = at(full_span);
            let written = at(name_span);
            let explain = service
                .symbol_explain(receipt.generation, symbol, &deadline())
                .unwrap();
            assert!(explain.data.execution.is_complete());
            assert_eq!(explain.data.entity.id, symbol);
            assert_eq!(explain.data.entity.kind, EntityKind::Field);
            assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
            assert_eq!(
                explain.data.entity.container,
                Some(rootlight_ir::ContainerRef::Entity(outer))
            );
            let sites = explain
                .data
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].id, definition);
            assert_eq!(sites[0].source, written);
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&full));
            assert_eq!(sites[0].target, OccurrenceTarget::Resolved { symbol });
            assert_eq!(sites[0].enclosing, Some(outer));
            let edges = explain
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(outer)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].id, relation);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&full));
            references.extend([written, full]);
        }
        assert_eq!(fields.len(), 6);
        assert_eq!(definitions.len(), 6);
        assert_eq!(relations.len(), 6);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 12);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            let span = reference.span();
            assert_eq!(
                chunk.bytes,
                RAW[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
            );
        }
        (interface, outer_ids, fields, definitions, relations)
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, RAW).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_variable_properties_keep_written_owners_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenProperty = (&'static str, ByteRange, ByteRange);
    struct WrittenVariable {
        name: &'static str,
        full: ByteRange,
        written: ByteRange,
        annotation: ByteRange,
        initializer: Option<ByteRange>,
        properties: &'static [WrittenProperty],
    }
    struct SourceFixture {
        path: &'static str,
        raw: &'static [u8],
        bytes: usize,
        crlf: usize,
        variables: &'static [WrittenVariable],
    }
    let cases: &[SourceFixture] = &[
        SourceFixture {
            path: "test/test-env.d.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_variable_type_properties/test/test-env.d.ts"
            ),
            bytes: 821,
            crlf: 36,
            variables: &[WrittenVariable {
                name: "jasmine",
                full: (661, 819),
                written: (661, 668),
                annotation: (668, 819),
                initializer: None,
                properties: &[("createSpy", (675, 780), (675, 684))],
            }],
        },
        SourceFixture {
            path: "test/e2e/svg.spec.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_variable_type_properties/test/e2e/svg.spec.ts"
            ),
            bytes: 4312,
            crlf: 151,
            variables: &[WrittenVariable {
                name: "globalStats",
                full: (89, 142),
                written: (89, 100),
                annotation: (100, 142),
                initializer: None,
                properties: &[
                    ("label", (107, 120), (107, 112)),
                    ("value", (124, 137), (124, 129)),
                ],
            }],
        },
        SourceFixture {
            path: "test/unit/features/v3/reactivity/ref.spec.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_variable_type_properties/test/unit/features/v3/reactivity/ref.spec.ts"
            ),
            bytes: 9709,
            crlf: 421,
            variables: &[WrittenVariable {
                name: "a",
                full: (6800, 6847),
                written: (6800, 6801),
                annotation: (6801, 6828),
                initializer: Some((6831, 6847)),
                properties: &[("x", (6805, 6826), (6805, 6806))],
            }],
        },
        SourceFixture {
            path: "types/test/v3/reactivity-test.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_variable_type_properties/types/test/v3/reactivity-test.ts"
            ),
            bytes: 9488,
            crlf: 397,
            variables: &[
                WrittenVariable {
                    name: "obj",
                    full: (5321, 5437),
                    written: (5321, 5324),
                    annotation: (5324, 5391),
                    initializer: Some((5394, 5437)),
                    properties: &[
                        ("a", (5333, 5342), (5333, 5334)),
                        ("b", (5348, 5362), (5348, 5349)),
                        ("c", (5368, 5386), (5368, 5369)),
                    ],
                },
                WrittenVariable {
                    name: "obj",
                    full: (6284, 6308),
                    written: (6284, 6287),
                    annotation: (6287, 6303),
                    initializer: Some((6306, 6308)),
                    properties: &[("x", (6291, 6301), (6291, 6292))],
                },
            ],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(doc.files.len(), 4);
        let mut modules = std::collections::BTreeSet::new();
        let mut variables = std::collections::BTreeSet::new();
        let mut variable_definitions = std::collections::BTreeSet::new();
        let mut variable_relations = std::collections::BTreeSet::new();
        let mut scoped_obj = std::collections::BTreeSet::new();
        let mut owner_frames = Vec::new();
        for (case_index, case) in cases.iter().enumerate() {
            assert_eq!(
                case.raw.len(),
                case.bytes,
                "whole unchanged original {}",
                case.path
            );
            assert_eq!(
                case.raw.windows(2).filter(|pair| *pair == b"\r\n").count(),
                case.crlf
            );
            let records = doc
                .files
                .iter()
                .filter(|file| file.path == case.path)
                .collect::<Vec<_>>();
            assert_eq!(records.len(), 1);
            let file = records[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(case.bytes).unwrap());
            assert_eq!(file.content_hash, content_hash(case.raw));
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let whole = at((0, u64::try_from(case.bytes).unwrap()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, case.raw);
            let selected_modules = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(selected_modules.len(), 1);
            let module = selected_modules[0];
            assert_eq!(module.canonical_name, case.path);
            assert_eq!(
                module.container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            assert!(modules.insert(module.id));
            for (variable_index, expected) in case.variables.iter().enumerate() {
                let full = at(expected.full);
                let written = at(expected.written);
                assert_eq!(
                    &case.raw[usize::try_from(expected.written.0).unwrap()
                        ..usize::try_from(expected.written.1).unwrap()],
                    expected.name.as_bytes()
                );
                assert!(
                    expected.full.0 <= expected.annotation.0
                        && expected.annotation.1 <= expected.full.1
                );
                if let Some(initializer) = expected.initializer {
                    assert!(expected.annotation.1 <= initializer.0);
                    assert_eq!(initializer.1, expected.full.1);
                    let bytes = &case.raw[usize::try_from(initializer.0).unwrap()
                        ..usize::try_from(initializer.1).unwrap()];
                    assert!(bytes.starts_with(b"{") && bytes.ends_with(b"}"));
                } else {
                    assert_eq!(expected.annotation.1, expected.full.1);
                }
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    definitions.len(),
                    1,
                    "actual Variable own Definition {} in {}",
                    expected.name,
                    case.path
                );
                let site = definitions[0];
                assert_eq!(site.syntax_kind, "typescript.identifier.definition");
                assert_eq!(
                    site.syntactic_text_hash,
                    content_hash(expected.name.as_bytes())
                );
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("the written Variable Definition resolves to its actual owner")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let variable = selected[0];
                assert_eq!(variable.kind, EntityKind::Variable);
                assert_eq!(variable.language, "typescript");
                assert_eq!(variable.canonical_name, expected.name);
                assert_eq!(variable.evidence.source.as_ref(), Some(&full));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = variable.container else {
                    panic!("the Variable retains its materialized semantic container")
                };
                assert_ne!(parent, symbol);
                assert_eq!(site.enclosing, Some(parent));
                let parents = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == parent)
                    .collect::<Vec<_>>();
                assert_eq!(parents.len(), 1);
                let parent_source = parents[0].evidence.source.as_ref().unwrap();
                assert_eq!(parent_source.repository(), receipt.repository);
                assert_eq!(parent_source.generation(), receipt.generation);
                assert_eq!(parent_source.content_hash(), file.content_hash);
                assert_eq!(parent_source.span().file(), file.id);
                assert!(parent_source.span().start_byte() <= expected.full.0);
                assert!(expected.full.1 <= parent_source.span().end_byte());
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1, "native full-declarator Variable Contains");
                assert!(variables.insert(symbol));
                assert!(variable_definitions.insert(site.id));
                assert!(variable_relations.insert(edges[0].id));
                if expected.name == "obj" {
                    assert!(scoped_obj.insert(symbol));
                }
                owner_frames.push((case_index, variable_index, symbol));
            }
        }
        assert_eq!(modules.len(), 4);
        assert_eq!(variables.len(), 5);
        assert_eq!(variable_definitions.len(), 5);
        assert_eq!(variable_relations.len(), 5);
        assert_eq!(
            scoped_obj.len(),
            2,
            "same-spelling declarations keep their actual lexical identities"
        );
        // All five actual Variables and their own Definitions precede the missing-Field probe.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(case_index, variable_index, parent) in &owner_frames {
            let case = &cases[case_index];
            let expected = &case.variables[variable_index];
            let file = doc
                .files
                .iter()
                .find(|file| file.path == case.path)
                .unwrap();
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            for &(name, full_span, name_span) in expected.properties {
                let full = at(full_span);
                let written = at(name_span);
                assert_eq!(
                    &case.raw[usize::try_from(name_span.0).unwrap()
                        ..usize::try_from(name_span.1).unwrap()],
                    name.as_bytes()
                );
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "one exact written Field Definition for {name} in {}",
                    case.path
                );
                let site = sites[0];
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(parent));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("the written Field Definition resolves to its actual Entity")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let entity = selected[0];
                assert_eq!(entity.kind, EntityKind::Field);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                assert!(!variables.contains(&symbol));
                assert!(fields.insert(symbol));
                assert!(definitions.insert(site.id));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    edges.len(),
                    1,
                    "native Contains keeps exact Field/{name} source"
                );
                assert!(relations.insert(edges[0].id));
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(explain.data.entity.id, symbol);
                assert_eq!(explain.data.entity.kind, EntityKind::Field);
                assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    explain.data.entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                let selected = explain
                    .data
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, site.id);
                assert_eq!(selected[0].source, written);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                assert_eq!(selected[0].enclosing, Some(parent));
                assert_eq!(selected[0].target, OccurrenceTarget::Resolved { symbol });
                let selected = explain
                    .data
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, edges[0].id);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                references.extend([written, full]);
            }
        }
        assert_eq!(fields.len(), 8);
        assert_eq!(definitions.len(), 8);
        assert_eq!(relations.len(), 8);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 16);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            let file = doc
                .files
                .iter()
                .find(|file| file.id == reference.span().file())
                .unwrap();
            let case = cases.iter().find(|case| case.path == file.path).unwrap();
            assert_eq!(
                chunk.bytes,
                case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        (
            modules,
            variables,
            variable_definitions,
            variable_relations,
            fields,
            definitions,
            relations,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for case in cases {
        let path = source.path().join(case.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, case.raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_function_return_properties_keep_written_owners_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenProperty = (&'static str, ByteRange, ByteRange);
    struct WrittenFunction {
        name: &'static str,
        full: ByteRange,
        written: ByteRange,
        parameters: ByteRange,
        return_type: ByteRange,
        body: ByteRange,
        properties: &'static [WrittenProperty],
    }
    struct SourceFixture {
        path: &'static str,
        raw: &'static [u8],
        bytes: usize,
        crlf: usize,
        functions: &'static [WrittenFunction],
    }
    let cases: &[SourceFixture] = &[
        SourceFixture {
            path: "src/core/util/props.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_return_properties/src/core/util/props.ts"
            ),
            bytes: 6685,
            crlf: 254,
            functions: &[WrittenFunction {
                name: "assertType",
                full: (3920, 4728),
                written: (3929, 3939),
                parameters: (3939, 3995),
                return_type: (3995, 4043),
                body: (4044, 4728),
                properties: &[
                    ("valid", (4002, 4016), (4002, 4007)),
                    ("expectedType", (4020, 4040), (4020, 4032)),
                ],
            }],
        },
        SourceFixture {
            path: "src/platforms/web/runtime/transition-util.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_return_properties/src/platforms/web/runtime/transition-util.ts"
            ),
            bytes: 5885,
            crlf: 215,
            functions: &[WrittenFunction {
                name: "getTransitionInfo",
                full: (3230, 5173),
                written: (3239, 3256),
                parameters: (3256, 3301),
                return_type: (3301, 3396),
                body: (3397, 5173),
                properties: &[
                    ("type", (3308, 3328), (3308, 3312)),
                    ("propCount", (3332, 3349), (3332, 3341)),
                    ("timeout", (3353, 3368), (3353, 3360)),
                    ("hasTransform", (3372, 3393), (3372, 3384)),
                ],
            }],
        },
        SourceFixture {
            path: "src/platforms/web/util/class.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_return_properties/src/platforms/web/util/class.ts"
            ),
            bytes: 2300,
            crlf: 87,
            functions: &[WrittenFunction {
                name: "mergeClassData",
                full: (827, 1102),
                written: (836, 850),
                parameters: (850, 896),
                return_type: (896, 939),
                body: (940, 1102),
                properties: &[
                    ("staticClass", (903, 922), (903, 914)),
                    ("class", (926, 936), (926, 931)),
                ],
            }],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(doc.files.len(), 3);
        let mut modules = std::collections::BTreeSet::new();
        let mut functions = std::collections::BTreeSet::new();
        let mut function_definitions = std::collections::BTreeSet::new();
        let mut function_relations = std::collections::BTreeSet::new();
        let mut signatures = std::collections::BTreeSet::new();
        let mut owner_frames = Vec::new();
        for (case_index, case) in cases.iter().enumerate() {
            assert_eq!(
                case.raw.len(),
                case.bytes,
                "whole unchanged original {}",
                case.path
            );
            assert_eq!(
                case.raw.windows(2).filter(|pair| *pair == b"\r\n").count(),
                case.crlf
            );
            let records = doc
                .files
                .iter()
                .filter(|file| file.path == case.path)
                .collect::<Vec<_>>();
            assert_eq!(records.len(), 1);
            let file = records[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(case.bytes).unwrap());
            assert_eq!(file.content_hash, content_hash(case.raw));
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let whole = at((0, u64::try_from(case.bytes).unwrap()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, case.raw);
            let selected_modules = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(selected_modules.len(), 1);
            let module = selected_modules[0];
            assert_eq!(module.canonical_name, case.path);
            assert_eq!(
                module.container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            assert!(modules.insert(module.id));
            for (function_index, expected) in case.functions.iter().enumerate() {
                let full = at(expected.full);
                let written = at(expected.written);
                assert_eq!(
                    &case.raw[usize::try_from(expected.written.0).unwrap()
                        ..usize::try_from(expected.written.1).unwrap()],
                    expected.name.as_bytes()
                );
                assert_eq!(expected.written.1, expected.parameters.0);
                assert_eq!(expected.parameters.1, expected.return_type.0);
                assert!(expected.return_type.1 <= expected.body.0);
                assert_eq!(expected.body.1, expected.full.1);
                let parameter_bytes = &case.raw[usize::try_from(expected.parameters.0).unwrap()
                    ..usize::try_from(expected.parameters.1).unwrap()];
                assert!(parameter_bytes.starts_with(b"(") && parameter_bytes.ends_with(b")"));
                let body_bytes = &case.raw[usize::try_from(expected.body.0).unwrap()
                    ..usize::try_from(expected.body.1).unwrap()];
                assert!(body_bytes.starts_with(b"{") && body_bytes.ends_with(b"}"));
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    definitions.len(),
                    1,
                    "actual Function own Definition {} in {}",
                    expected.name,
                    case.path
                );
                let site = definitions[0];
                assert_eq!(site.syntax_kind, "typescript.identifier.definition");
                assert_eq!(
                    site.syntactic_text_hash,
                    content_hash(expected.name.as_bytes())
                );
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("the written Function Definition resolves to its actual owner")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let function = selected[0];
                assert_eq!(function.kind, EntityKind::Function);
                assert_eq!(function.language, "typescript");
                assert_eq!(function.canonical_name, expected.name);
                assert_eq!(function.evidence.source.as_ref(), Some(&full));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = function.container else {
                    panic!("the Function retains its materialized semantic container")
                };
                assert_ne!(parent, symbol);
                assert_eq!(site.enclosing, Some(parent));
                let parents = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == parent)
                    .collect::<Vec<_>>();
                assert_eq!(parents.len(), 1);
                let parent_source = parents[0].evidence.source.as_ref().unwrap();
                assert_eq!(parent_source.repository(), receipt.repository);
                assert_eq!(parent_source.generation(), receipt.generation);
                assert_eq!(parent_source.content_hash(), file.content_hash);
                assert_eq!(parent_source.span().file(), file.id);
                assert!(parent_source.span().start_byte() <= expected.full.0);
                assert!(expected.full.1 <= parent_source.span().end_byte());
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1, "native full-declaration Function Contains");
                assert!(functions.insert(symbol));
                assert!(function_definitions.insert(site.id));
                assert!(function_relations.insert(edges[0].id));
                let expected_signature = std::str::from_utf8(parameter_bytes).unwrap();
                let mut own_signatures = 0;
                for envelope in logical_lexical_envelopes(doc) {
                    let signature =
                        rootlight_ir::decode_lexical_evidence_envelope(&envelope).unwrap();
                    if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                        && signature.subject() == rootlight_ir::FactRef::Entity(symbol)
                    {
                        assert!(!signature.is_truncated());
                        assert_eq!(signature.text(), expected_signature);
                        assert_eq!(
                            signature.complete_text_hash(),
                            content_hash(parameter_bytes)
                        );
                        assert_eq!(envelope.repository, receipt.repository);
                        assert_eq!(envelope.generation, receipt.generation);
                        assert_eq!(
                            envelope.evidence.source.as_ref(),
                            Some(&at(expected.parameters))
                        );
                        assert!(signatures.insert(envelope.id));
                        own_signatures += 1;
                    }
                }
                assert_eq!(
                    own_signatures, 1,
                    "one source-exact own Function parameter signature"
                );
                owner_frames.push((case_index, function_index, symbol));
            }
        }
        assert_eq!(modules.len(), 3);
        assert_eq!(functions.len(), 3);
        assert_eq!(function_definitions.len(), 3);
        assert_eq!(function_relations.len(), 3);
        assert_eq!(signatures.len(), 3);
        // Complete Function ownership keeps an absent carrier from masking lost return members.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(case_index, function_index, parent) in &owner_frames {
            let case = &cases[case_index];
            let expected = &case.functions[function_index];
            let file = doc
                .files
                .iter()
                .find(|file| file.path == case.path)
                .unwrap();
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            for &(name, full_span, name_span) in expected.properties {
                assert!(
                    expected.return_type.0 <= full_span.0 && full_span.1 <= expected.return_type.1
                );
                let full = at(full_span);
                let written = at(name_span);
                assert_eq!(
                    &case.raw[usize::try_from(name_span.0).unwrap()
                        ..usize::try_from(name_span.1).unwrap()],
                    name.as_bytes()
                );
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "one exact written Field Definition for {name} in {}",
                    case.path
                );
                let site = sites[0];
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(parent));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("the written Field Definition resolves to its actual Entity")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let entity = selected[0];
                assert_eq!(entity.kind, EntityKind::Field);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                assert!(!functions.contains(&symbol));
                assert!(fields.insert(symbol));
                assert!(definitions.insert(site.id));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    edges.len(),
                    1,
                    "native Contains keeps exact Field/{name} source"
                );
                assert!(relations.insert(edges[0].id));
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(explain.data.entity.id, symbol);
                assert_eq!(explain.data.entity.kind, EntityKind::Field);
                assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    explain.data.entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                let selected = explain
                    .data
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, site.id);
                assert_eq!(selected[0].source, written);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                assert_eq!(selected[0].enclosing, Some(parent));
                assert_eq!(selected[0].target, OccurrenceTarget::Resolved { symbol });
                let selected = explain
                    .data
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, edges[0].id);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                references.extend([written, full]);
            }
        }
        assert_eq!(fields.len(), 8);
        assert_eq!(definitions.len(), 8);
        assert_eq!(relations.len(), 8);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 16);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            let file = doc
                .files
                .iter()
                .find(|file| file.id == reference.span().file())
                .unwrap();
            let case = cases.iter().find(|case| case.path == file.path).unwrap();
            assert_eq!(
                chunk.bytes,
                case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        (
            modules,
            functions,
            function_definitions,
            function_relations,
            signatures,
            fields,
            definitions,
            relations,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for case in cases {
        let path = source.path().join(case.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, case.raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_function_signature_return_properties_keep_written_owner_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenProperty = (&'static str, ByteRange, ByteRange);
    const PATH: &str = "test/e2e/svg.spec.ts";
    const RAW: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_variable_type_properties/test/e2e/svg.spec.ts"
    );
    const PROPERTIES: &[WrittenProperty] =
        &[("x", (239, 248), (239, 240)), ("y", (252, 261), (252, 253))];
    const LEGACY_PROPERTIES: &[WrittenProperty] = &[
        ("label", (107, 120), (107, 112)),
        ("value", (124, 137), (124, 129)),
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(RAW.len(), 4312);
        assert_eq!(RAW.windows(2).filter(|pair| *pair == b"\r\n").count(), 151);
        assert_eq!(doc.files.len(), 1);
        let file = &doc.files[0];
        assert_eq!(file.path, PATH);
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, 4312);
        assert_eq!(file.content_hash, content_hash(RAW));
        let at = |range: ByteRange| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, range.0, range.1).unwrap(),
                file.content_hash,
                None,
            )
        };
        let whole = at((0, 4312));
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, RAW);
        let modules = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module && entity.evidence.source.as_ref() == Some(&whole)
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1);
        let module = modules[0];
        assert_eq!(module.canonical_name, PATH);
        assert_eq!(
            module.container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        let definition = |kind: EntityKind,
                          name: &str,
                          full_span: ByteRange,
                          name_span: ByteRange,
                          syntax: Option<&str>| {
            let full = at(full_span);
            let written = at(name_span);
            assert_eq!(
                &RAW[usize::try_from(name_span.0).unwrap()..usize::try_from(name_span.1).unwrap()],
                name.as_bytes()
            );
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "written {kind:?} Definition {name}");
            let site = sites[0];
            if let Some(syntax) = syntax {
                assert_eq!(site.syntax_kind, syntax);
            }
            assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(site.evidence.source.as_ref(), Some(&full));
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("the written {kind:?} Definition {name} resolves to its actual Entity")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            let entity = entities[0];
            assert_eq!(entity.kind, kind);
            assert_eq!(entity.language, "typescript");
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.evidence.source.as_ref(), Some(&full));
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                panic!("the written {kind:?} {name} retains its actual semantic parent")
            };
            assert_ne!(parent, symbol);
            assert_eq!(site.enclosing, Some(parent));
            let parents = doc
                .entities
                .iter()
                .filter(|entity| entity.id == parent)
                .collect::<Vec<_>>();
            assert_eq!(parents.len(), 1);
            let parent_source = parents[0].evidence.source.as_ref().unwrap();
            assert_eq!(parent_source.repository(), receipt.repository);
            assert_eq!(parent_source.generation(), receipt.generation);
            assert_eq!(parent_source.content_hash(), file.content_hash);
            assert_eq!(parent_source.span().file(), file.id);
            assert!(parent_source.span().start_byte() <= full_span.0);
            assert!(full_span.1 <= parent_source.span().end_byte());
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&full)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1, "native FULL Contains for {kind:?} {name}");
            (symbol, site.id, edges[0].id, parent)
        };
        let function = definition(
            EntityKind::Function,
            "valueToPoint",
            (154, 264),
            (163, 175),
            Some("typescript.identifier.definition"),
        );
        assert_eq!(function.3, module.id);
        assert!(RAW[154..264].starts_with(b"function valueToPoint("));
        let parameter_bytes = &RAW[175..232];
        assert!(parameter_bytes.starts_with(b"(") && parameter_bytes.ends_with(b")"));
        let mut signatures = std::collections::BTreeSet::new();
        for envelope in logical_lexical_envelopes(doc) {
            let signature = rootlight_ir::decode_lexical_evidence_envelope(&envelope).unwrap();
            if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                && signature.subject() == rootlight_ir::FactRef::Entity(function.0)
            {
                assert!(!signature.is_truncated());
                assert_eq!(
                    signature.text(),
                    std::str::from_utf8(parameter_bytes).unwrap()
                );
                assert_eq!(
                    signature.complete_text_hash(),
                    content_hash(parameter_bytes)
                );
                assert_eq!(envelope.repository, receipt.repository);
                assert_eq!(envelope.generation, receipt.generation);
                assert_eq!(envelope.evidence.source.as_ref(), Some(&at((175, 232))));
                assert!(signatures.insert(envelope.id));
            }
        }
        assert_eq!(signatures.len(), 1, "one source-exact own formal Signature");
        let variable = definition(
            EntityKind::Variable,
            "globalStats",
            (89, 142),
            (89, 100),
            Some("typescript.identifier.definition"),
        );
        assert_eq!(variable.3, module.id);
        assert_ne!(variable.0, function.0);
        let mut legacy_fields = std::collections::BTreeSet::new();
        let mut legacy_definitions = std::collections::BTreeSet::new();
        let mut legacy_relations = std::collections::BTreeSet::new();
        for &(name, full, written) in LEGACY_PROPERTIES {
            let field = definition(
                EntityKind::Field,
                name,
                full,
                written,
                Some("typescript.variable_field.property_identifier.definition"),
            );
            assert_eq!(field.3, variable.0);
            assert!(legacy_fields.insert(field.0));
            assert!(legacy_definitions.insert(field.1));
            assert!(legacy_relations.insert(field.2));
        }
        assert_eq!(legacy_fields.len(), 2);
        let mut call_sites = std::collections::BTreeSet::new();
        for (written, full) in [((632, 644), (632, 666)), ((1163, 1175), (1163, 1203))] {
            let source = at(written);
            assert_eq!(
                &RAW[usize::try_from(written.0).unwrap()..usize::try_from(written.1).unwrap()],
                b"valueToPoint"
            );
            let call = &RAW[usize::try_from(full.0).unwrap()..usize::try_from(full.1).unwrap()];
            assert!(call.starts_with(b"valueToPoint(") && call.ends_with(b")"));
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::CallSite && site.source == source)
                .collect::<Vec<_>>();
            assert_eq!(
                sites.len(),
                1,
                "existing valueToPoint call remains observable"
            );
            assert_eq!(sites[0].syntactic_text_hash, content_hash(b"valueToPoint"));
            assert!(call_sites.insert(sites[0].id));
        }
        assert_eq!(call_sites.len(), 2);
        // Existing owner and neighboring facts prevent a missing carrier from masking lost members.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(name, full_span, name_span) in PROPERTIES {
            let full = at(full_span);
            let written = at(name_span);
            let field = definition(EntityKind::Field, name, full_span, name_span, None);
            assert_eq!(field.3, function.0);
            assert_ne!(field.0, function.0);
            assert!(!legacy_fields.contains(&field.0));
            assert!(fields.insert(field.0));
            assert!(definitions.insert(field.1));
            assert!(relations.insert(field.2));
            let explain = service
                .symbol_explain(receipt.generation, field.0, &deadline())
                .unwrap();
            assert!(explain.data.execution.is_complete());
            assert_eq!(explain.data.entity.id, field.0);
            assert_eq!(explain.data.entity.kind, EntityKind::Field);
            assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
            assert_eq!(
                explain.data.entity.container,
                Some(rootlight_ir::ContainerRef::Entity(function.0))
            );
            let selected = explain
                .data
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].id, field.1);
            assert_eq!(selected[0].source, written);
            assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
            assert_eq!(selected[0].enclosing, Some(function.0));
            assert_eq!(
                selected[0].target,
                OccurrenceTarget::Resolved { symbol: field.0 }
            );
            let selected = explain
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(function.0)
                        && edge.object == RelationEndpoint::Entity(field.0)
                })
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].id, field.2);
            assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
            references.extend([written, full]);
        }
        assert_eq!(fields.len(), 2);
        assert_eq!(definitions.len(), 2);
        assert_eq!(relations.len(), 2);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 4);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            assert_eq!(
                chunk.bytes,
                RAW[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        (
            module.id,
            function,
            signatures,
            variable,
            legacy_fields,
            legacy_definitions,
            legacy_relations,
            call_sites,
            fields,
            definitions,
            relations,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let fixture = source.path().join(PATH);
    fs::create_dir_all(fixture.parent().unwrap()).unwrap();
    fs::write(fixture, RAW).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_parameter_properties_keep_actual_named_owners_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenProperty = (&'static str, ByteRange, ByteRange);
    struct WrittenParameter {
        name: &'static str,
        written: ByteRange,
        full: ByteRange,
        annotation: ByteRange,
        object: ByteRange,
        formal: ByteRange,
        callable: ByteRange,
        named_callable: Option<(&'static str, ByteRange)>,
        optional: bool,
        properties: &'static [WrittenProperty],
    }
    struct SourceFixture {
        path: &'static str,
        raw: &'static [u8],
        bytes: usize,
        crlf: usize,
        parameters: &'static [WrittenParameter],
    }
    let cases: &[SourceFixture] = &[
        SourceFixture {
            path: "packages/compiler-sfc/src/stylePreprocessors.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_type_properties/packages/compiler-sfc/src/stylePreprocessors.ts"
            ),
            bytes: 3386,
            crlf: 135,
            parameters: &[WrittenParameter {
                name: "options",
                written: (215, 222),
                full: (215, 354),
                annotation: (222, 354),
                object: (224, 354),
                formal: (157, 357),
                callable: (157, 385),
                named_callable: None,
                optional: false,
                properties: &[
                    ("additionalData", (255, 327), (255, 269)),
                    ("filename", (333, 349), (333, 341)),
                ],
            }],
        },
        SourceFixture {
            path: "src/compiler/create-compiler.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_type_properties/src/compiler/create-compiler.ts"
            ),
            bytes: 2603,
            crlf: 83,
            parameters: &[
                WrittenParameter {
                    name: "range",
                    written: (675, 680),
                    full: (675, 712),
                    annotation: (680, 712),
                    object: (682, 712),
                    formal: (634, 743),
                    callable: (634, 799),
                    named_callable: None,
                    optional: false,
                    properties: &[
                        ("start", (684, 697), (684, 689)),
                        ("end", (699, 710), (699, 702)),
                    ],
                },
                WrittenParameter {
                    name: "range",
                    written: (1060, 1065),
                    full: (1060, 1097),
                    annotation: (1065, 1097),
                    object: (1067, 1097),
                    formal: (1002, 1136),
                    callable: (1002, 1562),
                    named_callable: None,
                    optional: false,
                    properties: &[
                        ("start", (1069, 1082), (1069, 1074)),
                        ("end", (1084, 1095), (1084, 1087)),
                    ],
                },
            ],
        },
        SourceFixture {
            path: "src/compiler/helpers.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_type_properties/src/compiler/helpers.ts"
            ),
            bytes: 6144,
            crlf: 243,
            parameters: &[WrittenParameter {
                name: "range",
                written: (5924, 5929),
                full: (5924, 5964),
                annotation: (5930, 5964),
                object: (5932, 5964),
                formal: (5912, 5965),
                callable: (5891, 6142),
                named_callable: Some(("rangeSetItem", (5900, 5912))),
                optional: true,
                properties: &[
                    ("start", (5934, 5948), (5934, 5939)),
                    ("end", (5950, 5962), (5950, 5953)),
                ],
            }],
        },
        SourceFixture {
            path: "src/core/components/keep-alive.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_type_properties/src/core/components/keep-alive.ts"
            ),
            bytes: 4529,
            crlf: 171,
            parameters: &[WrittenParameter {
                name: "keepAliveInstance",
                written: (1042, 1059),
                full: (1042, 1151),
                annotation: (1059, 1151),
                object: (1061, 1151),
                formal: (1037, 1175),
                callable: (1018, 1507),
                named_callable: Some(("pruneCache", (1027, 1037))),
                optional: false,
                properties: &[
                    ("cache", (1068, 1088), (1068, 1073)),
                    ("keys", (1094, 1108), (1094, 1098)),
                    ("_vnode", (1114, 1127), (1114, 1120)),
                    ("$vnode", (1133, 1146), (1133, 1139)),
                ],
            }],
        },
        SourceFixture {
            path: "types/v3-define-component.d.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_generic_type_parameter_uses/v3-define-component.d.ts"
            ),
            bytes: 5023,
            crlf: 201,
            parameters: &[
                WrittenParameter {
                    name: "options",
                    written: (4493, 4500),
                    full: (4493, 4618),
                    annotation: (4500, 4618),
                    object: (4502, 4618),
                    formal: (4492, 4619),
                    callable: (4385, 4643),
                    named_callable: Some(("defineComponent", (4394, 4409))),
                    optional: false,
                    properties: &[
                        ("functional", (4507, 4523), (4507, 4517)),
                        ("props", (4527, 4546), (4527, 4532)),
                        ("render", (4550, 4615), (4550, 4556)),
                    ],
                },
                WrittenParameter {
                    name: "options",
                    written: (4863, 4870),
                    full: (4863, 4989),
                    annotation: (4870, 4989),
                    object: (4872, 4989),
                    formal: (4862, 4990),
                    callable: (4721, 5021),
                    named_callable: Some(("defineComponent", (4730, 4745))),
                    optional: false,
                    properties: &[
                        ("functional", (4877, 4893), (4877, 4887)),
                        ("props", (4897, 4917), (4897, 4902)),
                        ("render", (4921, 4986), (4921, 4927)),
                    ],
                },
            ],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(doc.files.len(), 5);
        assert_eq!(cases.iter().map(|case| case.bytes).sum::<usize>(), 21685);
        let mut module_ids = std::collections::BTreeSet::new();
        let mut parameter_ids = std::collections::BTreeSet::new();
        let mut parameter_definitions = std::collections::BTreeSet::new();
        let mut parameter_contains = std::collections::BTreeSet::new();
        let mut signatures = std::collections::BTreeSet::new();
        let mut existing_observables = std::collections::BTreeSet::new();
        let mut owner_frames = Vec::new();
        let mut required_properties = 0;
        let mut optional_properties = 0;
        for (case_index, case) in cases.iter().enumerate() {
            assert_eq!(case.raw.len(), case.bytes, "whole original {}", case.path);
            assert_eq!(
                case.raw.windows(2).filter(|pair| *pair == b"\r\n").count(),
                case.crlf
            );
            let slice = |range: ByteRange| {
                &case.raw[usize::try_from(range.0).unwrap()..usize::try_from(range.1).unwrap()]
            };
            let files = doc
                .files
                .iter()
                .filter(|file| file.path == case.path)
                .collect::<Vec<_>>();
            assert_eq!(files.len(), 1);
            let file = files[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(case.bytes).unwrap());
            assert_eq!(file.content_hash, content_hash(case.raw));
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let whole = at((0, u64::try_from(case.bytes).unwrap()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, case.raw);
            let modules = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(modules.len(), 1);
            let module = modules[0];
            assert_eq!(module.canonical_name, case.path);
            assert_eq!(
                module.container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            assert!(module_ids.insert(module.id));
            let imports = doc
                .occurrences
                .iter()
                .filter(|site| site.file == file.id && site.role == OccurrenceRole::ImportUse)
                .collect::<Vec<_>>();
            assert!(
                !imports.is_empty(),
                "whole-source imports remain observable in {}",
                case.path
            );
            for site in imports {
                assert_eq!(site.source.repository(), receipt.repository);
                assert_eq!(site.source.generation(), receipt.generation);
                assert_eq!(site.source.content_hash(), file.content_hash);
                assert!(existing_observables.insert(site.id));
            }
            for (parameter_index, parameter) in case.parameters.iter().enumerate() {
                assert_eq!(slice(parameter.written), parameter.name.as_bytes());
                assert_eq!(parameter.written.0, parameter.full.0);
                assert!(parameter.written.1 <= parameter.annotation.0);
                assert!(slice(parameter.annotation).starts_with(b":"));
                assert_eq!(
                    slice((parameter.written.1, parameter.annotation.0)),
                    if parameter.optional {
                        b"?".as_slice()
                    } else {
                        b"".as_slice()
                    }
                );
                assert!(
                    slice(parameter.object).starts_with(b"{")
                        && slice(parameter.object).ends_with(b"}")
                );
                assert_eq!(parameter.annotation.1, parameter.object.1);
                assert_eq!(parameter.full.1, parameter.object.1);
                assert!(parameter.annotation.0 < parameter.object.0);
                assert!(
                    parameter.formal.0 < parameter.full.0 && parameter.full.1 < parameter.formal.1
                );
                assert!(
                    parameter.callable.0 <= parameter.formal.0
                        && parameter.formal.1 <= parameter.callable.1
                );
                assert!(
                    slice(parameter.formal).starts_with(b"(")
                        && slice(parameter.formal).ends_with(b")")
                );
                if parameter.optional {
                    optional_properties += parameter.properties.len();
                } else {
                    required_properties += parameter.properties.len();
                }
                let written = at(parameter.written);
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    definitions.len(),
                    1,
                    "actual named Parameter Definition {} at {:?}",
                    parameter.name,
                    parameter.written
                );
                let definition = definitions[0];
                assert_eq!(definition.syntax_kind, "typescript.identifier.definition");
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(parameter.name.as_bytes())
                );
                assert_eq!(definition.evidence.source.as_ref(), Some(&written));
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!(
                        "the written Parameter {} resolves to its actual Entity",
                        parameter.name
                    )
                };
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                let parameter_entity = entities[0];
                assert_eq!(parameter_entity.kind, EntityKind::Parameter);
                assert_eq!(parameter_entity.language, "typescript");
                assert_eq!(parameter_entity.canonical_name, parameter.name);
                assert_eq!(parameter_entity.evidence.source.as_ref(), Some(&written));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = parameter_entity.container
                else {
                    panic!("the actual Parameter retains its existing semantic container")
                };
                assert_eq!(definition.enclosing, Some(parent));
                assert_ne!(parent, symbol);
                let contains = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&written)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    contains.len(),
                    1,
                    "native NAME Contains for actual Parameter {}",
                    parameter.name
                );
                let mut ancestry = std::collections::BTreeSet::new();
                let mut ancestor = parent;
                loop {
                    assert!(
                        ancestry.insert(ancestor),
                        "actual Parameter ancestry is acyclic"
                    );
                    assert!(ancestry.len() <= doc.entities.len());
                    let ancestors = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == ancestor)
                        .collect::<Vec<_>>();
                    assert_eq!(ancestors.len(), 1);
                    let entity = ancestors[0];
                    assert_eq!(entity.language, "typescript");
                    let evidence = entity.evidence.source.as_ref().unwrap();
                    assert_eq!(evidence.repository(), receipt.repository);
                    assert_eq!(evidence.generation(), receipt.generation);
                    assert_eq!(evidence.span().file(), file.id);
                    assert_eq!(evidence.content_hash(), file.content_hash);
                    assert!(evidence.span().start_byte() <= parameter.full.0);
                    assert!(parameter.full.1 <= evidence.span().end_byte());
                    if ancestor == module.id {
                        assert_eq!(
                            entity.container,
                            Some(rootlight_ir::ContainerRef::File(file.id))
                        );
                        break;
                    }
                    let Some(rootlight_ir::ContainerRef::Entity(next)) = entity.container else {
                        panic!("the actual Parameter ancestry reaches its own whole-file Module")
                    };
                    ancestor = next;
                }
                // Native Scope facts are private lowering inputs; durable IR proves the actual
                // rooted Entity ancestry and authentic named-callable Signatures instead.
                if let Some((name, name_span)) = parameter.named_callable {
                    let owners = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == parent)
                        .collect::<Vec<_>>();
                    assert_eq!(owners.len(), 1);
                    let owner = owners[0];
                    assert_eq!(owner.kind, EntityKind::Function);
                    assert_eq!(owner.canonical_name, name);
                    assert_eq!(
                        owner.evidence.source.as_ref(),
                        Some(&at(parameter.callable))
                    );
                    assert_eq!(slice(name_span), name.as_bytes());
                    let sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == at(name_span)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(sites.len(), 1);
                    assert_eq!(sites[0].syntax_kind, "typescript.identifier.definition");
                    assert_eq!(
                        sites[0].evidence.source.as_ref(),
                        Some(&at(parameter.callable))
                    );
                    assert_eq!(
                        sites[0].target,
                        OccurrenceTarget::Resolved { symbol: parent }
                    );
                    let mut own_signatures = std::collections::BTreeSet::new();
                    for envelope in logical_lexical_envelopes(doc) {
                        let signature =
                            rootlight_ir::decode_lexical_evidence_envelope(&envelope).unwrap();
                        if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                            && signature.subject() == rootlight_ir::FactRef::Entity(parent)
                        {
                            assert!(!signature.is_truncated());
                            assert_eq!(
                                signature.text(),
                                std::str::from_utf8(slice(parameter.formal)).unwrap()
                            );
                            assert_eq!(
                                signature.complete_text_hash(),
                                content_hash(slice(parameter.formal))
                            );
                            assert_eq!(envelope.repository, receipt.repository);
                            assert_eq!(envelope.generation, receipt.generation);
                            assert_eq!(
                                envelope.evidence.source.as_ref(),
                                Some(&at(parameter.formal))
                            );
                            assert!(own_signatures.insert(envelope.id));
                            assert!(signatures.insert(envelope.id));
                        }
                    }
                    assert_eq!(
                        own_signatures.len(),
                        1,
                        "one authentic own formal Signature for {name}"
                    );
                }
                assert!(
                    parameter_ids.insert(symbol),
                    "same-name Parameters retain their distinct actual scope identities"
                );
                assert!(parameter_definitions.insert(definition.id));
                assert!(parameter_contains.insert(contains[0].id));
                owner_frames.push((case_index, parameter_index, symbol));
            }
            if case.path == "src/compiler/helpers.ts" {
                let alias_full = at((159, 204));
                let alias_name = at((164, 169));
                assert_eq!(slice((164, 169)), b"Range");
                let alias_sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == alias_name
                    })
                    .collect::<Vec<_>>();
                assert_eq!(alias_sites.len(), 1);
                assert_eq!(alias_sites[0].evidence.source.as_ref(), Some(&alias_full));
                let OccurrenceTarget::Resolved { symbol: alias } = alias_sites[0].target else {
                    panic!("the existing named Range TypeAlias remains materialized")
                };
                let aliases = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == alias)
                    .collect::<Vec<_>>();
                assert_eq!(aliases.len(), 1);
                assert_eq!(aliases[0].kind, EntityKind::TypeAlias);
                assert_eq!(aliases[0].canonical_name, "Range");
                assert_eq!(aliases[0].evidence.source.as_ref(), Some(&alias_full));
                assert_eq!(
                    aliases[0].container,
                    Some(rootlight_ir::ContainerRef::Entity(module.id))
                );
                assert!(existing_observables.insert(alias_sites[0].id));
                for (name, full, name_span) in [
                    ("start", (174, 188), (174, 179)),
                    ("end", (190, 202), (190, 193)),
                ] {
                    assert_eq!(slice(name_span), name.as_bytes());
                    let full = at(full);
                    let sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == at(name_span)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(sites.len(), 1, "existing direct Alias Field {name}");
                    let site = sites[0];
                    assert_eq!(
                        site.syntax_kind,
                        "typescript.type_alias.property_identifier.definition"
                    );
                    assert_eq!(site.evidence.source.as_ref(), Some(&full));
                    assert_eq!(site.enclosing, Some(alias));
                    let OccurrenceTarget::Resolved { symbol } = site.target else {
                        panic!("existing Alias Field stays resolved")
                    };
                    let entities = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == symbol)
                        .collect::<Vec<_>>();
                    assert_eq!(entities.len(), 1);
                    assert_eq!(entities[0].kind, EntityKind::Field);
                    assert_eq!(entities[0].canonical_name, name);
                    assert_eq!(entities[0].evidence.source.as_ref(), Some(&full));
                    assert_eq!(
                        entities[0].container,
                        Some(rootlight_ir::ContainerRef::Entity(alias))
                    );
                    let contains = doc
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(alias)
                                && edge.object == RelationEndpoint::Entity(symbol)
                                && edge.evidence.source.as_ref() == Some(&full)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(contains.len(), 1);
                    assert!(existing_observables.insert(site.id));
                    assert!(existing_observables.insert(contains[0].id));
                }
            }
        }
        assert_eq!(module_ids.len(), 5);
        assert_eq!(parameter_ids.len(), 7);
        assert_eq!(parameter_definitions.len(), 7);
        assert_eq!(parameter_contains.len(), 7);
        assert_eq!(signatures.len(), 4);
        assert_eq!((required_properties, optional_properties), (16, 2));
        // All seven genuine carriers pass before the first additionalData Field is requested.
        let mut field_ids = std::collections::BTreeSet::new();
        let mut field_definitions = std::collections::BTreeSet::new();
        let mut field_contains = std::collections::BTreeSet::new();
        for (case_index, case) in cases.iter().enumerate() {
            let file = doc
                .files
                .iter()
                .find(|file| file.path == case.path)
                .unwrap();
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let mut references = Vec::new();
            for &(frame_case, parameter_index, parameter) in &owner_frames {
                if frame_case != case_index {
                    continue;
                }
                let owner = &case.parameters[parameter_index];
                for &(name, full_span, name_span) in owner.properties {
                    assert!(owner.object.0 < full_span.0 && full_span.1 < owner.object.1);
                    assert!(full_span.0 <= name_span.0 && name_span.1 <= full_span.1);
                    let full = at(full_span);
                    let written = at(name_span);
                    assert_eq!(
                        &case.raw[usize::try_from(name_span.0).unwrap()
                            ..usize::try_from(name_span.1).unwrap()],
                        name.as_bytes()
                    );
                    let sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        sites.len(),
                        1,
                        "one exact written Field Definition for {name} in {}",
                        case.path
                    );
                    let site = sites[0];
                    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                    assert_eq!(site.evidence.source.as_ref(), Some(&full));
                    assert_eq!(site.enclosing, Some(parameter));
                    let OccurrenceTarget::Resolved { symbol } = site.target else {
                        panic!(
                            "the written member {name} resolves to its actual Parameter-owned Field"
                        )
                    };
                    let entities = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == symbol)
                        .collect::<Vec<_>>();
                    assert_eq!(entities.len(), 1);
                    let entity = entities[0];
                    assert_eq!(entity.kind, EntityKind::Field);
                    assert_eq!(entity.language, "typescript");
                    assert_eq!(entity.canonical_name, name);
                    assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                    assert_eq!(
                        entity.container,
                        Some(rootlight_ir::ContainerRef::Entity(parameter))
                    );
                    assert!(!parameter_ids.contains(&symbol));
                    let contains = doc
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(parameter)
                                && edge.object == RelationEndpoint::Entity(symbol)
                                && edge.evidence.source.as_ref() == Some(&full)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        contains.len(),
                        1,
                        "native FULL Field-to-Parameter Contains for {name}"
                    );
                    assert!(field_ids.insert(symbol));
                    assert!(field_definitions.insert(site.id));
                    assert!(field_contains.insert(contains[0].id));
                    let explain = service
                        .symbol_explain(receipt.generation, symbol, &deadline())
                        .unwrap();
                    assert!(explain.data.execution.is_complete());
                    assert_eq!(explain.data.entity.id, symbol);
                    assert_eq!(explain.data.entity.kind, EntityKind::Field);
                    assert_eq!(
                        explain.data.entity.container,
                        Some(rootlight_ir::ContainerRef::Entity(parameter))
                    );
                    assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                    let definitions = explain
                        .data
                        .occurrences
                        .iter()
                        .filter(|entry| entry.role == OccurrenceRole::Definition)
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1);
                    assert_eq!(definitions[0].id, site.id);
                    assert_eq!(definitions[0].source, written);
                    assert_eq!(definitions[0].evidence.source.as_ref(), Some(&full));
                    assert_eq!(definitions[0].enclosing, Some(parameter));
                    assert_eq!(definitions[0].target, OccurrenceTarget::Resolved { symbol });
                    let selected = explain
                        .data
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(parameter)
                                && edge.object == RelationEndpoint::Entity(symbol)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(selected.len(), 1);
                    assert_eq!(selected[0].id, contains[0].id);
                    assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                    references.extend([written, full]);
                }
            }
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    references.clone(),
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), references.len());
            for (chunk, reference) in read.data.chunks.iter().zip(&references) {
                assert_eq!(&chunk.reference, reference);
                assert_eq!(
                    chunk.bytes,
                    case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                        ..usize::try_from(reference.span().end_byte()).unwrap()]
                );
            }
        }
        assert_eq!(field_ids.len(), 18);
        assert_eq!(field_definitions.len(), 18);
        assert_eq!(field_contains.len(), 18);
        (
            module_ids,
            parameter_ids,
            parameter_definitions,
            parameter_contains,
            signatures,
            existing_observables,
            owner_frames,
            field_ids,
            field_definitions,
            field_contains,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for case in cases {
        let path = source.path().join(case.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, case.raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_function_type_return_properties_keep_alias_owners_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenProperty = (&'static str, ByteRange, ByteRange);
    struct WrittenBinder {
        name: &'static str,
        full: ByteRange,
        written: ByteRange,
        uses: &'static [ByteRange],
    }
    struct WrittenAlias {
        name: &'static str,
        full: ByteRange,
        written: ByteRange,
        value: ByteRange,
        parameters: ByteRange,
        object: ByteRange,
        type_parameters: Option<ByteRange>,
        binders: &'static [WrittenBinder],
        properties: &'static [WrittenProperty],
    }
    struct SourceFixture {
        path: &'static str,
        raw: &'static [u8],
        bytes: usize,
        crlf: usize,
        alias: WrittenAlias,
    }
    let cases: &[SourceFixture] = &[
        SourceFixture {
            path: "src/v3/apiAsyncComponent.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_type_return_properties/src/v3/apiAsyncComponent.ts"
            ),
            bytes: 3085,
            crlf: 117,
            alias: WrittenAlias {
                name: "AsyncComponentFactory",
                full: (346, 482),
                written: (351, 372),
                value: (375, 482),
                parameters: (375, 377),
                object: (381, 482),
                type_parameters: None,
                binders: &[],
                properties: &[
                    ("component", (386, 409), (386, 395)),
                    ("loading", (413, 426), (413, 420)),
                    ("error", (430, 441), (430, 435)),
                    ("delay", (445, 459), (445, 450)),
                    ("timeout", (463, 479), (463, 470)),
                ],
            },
        },
        SourceFixture {
            path: "src/v3/reactivity/ref.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_type_return_properties/src/v3/reactivity/ref.ts"
            ),
            bytes: 7242,
            crlf: 293,
            alias: WrittenAlias {
                name: "CustomRefFactory",
                full: (3473, 3600),
                written: (3478, 3494),
                value: (3500, 3600),
                parameters: (3500, 3549),
                object: (3553, 3600),
                type_parameters: Some((3494, 3497)),
                binders: &[WrittenBinder {
                    name: "T",
                    full: (3495, 3496),
                    written: (3495, 3496),
                    uses: &[(3569, 3570), (3587, 3588)],
                }],
                properties: &[
                    ("get", (3558, 3570), (3558, 3561)),
                    ("set", (3574, 3597), (3574, 3577)),
                ],
            },
        },
        SourceFixture {
            path: "types/options.d.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/types/options.d.ts"
            ),
            bytes: 9418,
            crlf: 349,
            alias: WrittenAlias {
                name: "AsyncComponentFactory",
                full: (2053, 2436),
                written: (2058, 2079),
                value: (2230, 2436),
                parameters: (2230, 2232),
                object: (2236, 2436),
                type_parameters: Some((2079, 2227)),
                binders: &[
                    WrittenBinder {
                        name: "Data",
                        full: (2084, 2109),
                        written: (2084, 2088),
                        uses: &[(2284, 2288)],
                    },
                    WrittenBinder {
                        name: "Methods",
                        full: (2114, 2145),
                        written: (2114, 2121),
                        uses: &[(2290, 2297)],
                    },
                    WrittenBinder {
                        name: "Computed",
                        full: (2150, 2176),
                        written: (2150, 2158),
                        uses: &[(2299, 2307)],
                    },
                    WrittenBinder {
                        name: "Props",
                        full: (2181, 2201),
                        written: (2181, 2186),
                        uses: &[(2309, 2314)],
                    },
                    WrittenBinder {
                        name: "SetupBindings",
                        full: (2206, 2224),
                        written: (2206, 2219),
                        uses: &[(2316, 2329)],
                    },
                ],
                properties: &[
                    ("component", (2241, 2335), (2241, 2250)),
                    ("loading", (2339, 2366), (2339, 2346)),
                    ("error", (2370, 2395), (2370, 2375)),
                    ("delay", (2399, 2413), (2399, 2404)),
                    ("timeout", (2417, 2433), (2417, 2424)),
                ],
            },
        },
    ];
    assert_eq!(cases.iter().map(|case| case.bytes).sum::<usize>(), 19_745);
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(doc.files.len(), 3);
        let lexical = logical_lexical_envelopes(doc);
        let mut modules = std::collections::BTreeSet::new();
        let mut aliases = std::collections::BTreeSet::new();
        let mut owner_definitions = std::collections::BTreeSet::new();
        let mut owner_relations = std::collections::BTreeSet::new();
        let mut observables = std::collections::BTreeSet::new();
        let mut owner_frames = Vec::new();
        for (case_index, case) in cases.iter().enumerate() {
            assert_eq!(
                case.raw.len(),
                case.bytes,
                "whole unchanged original {}",
                case.path
            );
            assert_eq!(
                case.raw.windows(2).filter(|pair| *pair == b"\r\n").count(),
                case.crlf
            );
            let selected = doc
                .files
                .iter()
                .filter(|file| file.path == case.path)
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            let file = selected[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(case.bytes).unwrap());
            assert_eq!(file.content_hash, content_hash(case.raw));
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let slice = |range: ByteRange| {
                &case.raw[usize::try_from(range.0).unwrap()..usize::try_from(range.1).unwrap()]
            };
            let whole = at((0, u64::try_from(case.bytes).unwrap()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, case.raw);
            let selected = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            let module = selected[0];
            assert_eq!(module.canonical_name, case.path);
            assert_eq!(module.language, "typescript");
            assert_eq!(
                module.container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            assert!(modules.insert(module.id));
            let imports = doc
                .occurrences
                .iter()
                .filter(|site| site.file == file.id && site.role == OccurrenceRole::ImportUse)
                .collect::<Vec<_>>();
            assert!(
                !imports.is_empty(),
                "whole-source imports remain observable in {}",
                case.path
            );
            for site in imports {
                assert_eq!(site.source.repository(), receipt.repository);
                assert_eq!(site.source.generation(), receipt.generation);
                assert_eq!(site.source.content_hash(), file.content_hash);
                assert!(observables.insert(site.id));
            }
            let expected = &case.alias;
            assert_eq!(slice(expected.written), expected.name.as_bytes());
            assert!(slice(expected.full).starts_with(b"type "));
            assert!(expected.full.0 < expected.written.0 && expected.written.1 <= expected.value.0);
            assert_eq!(expected.value.0, expected.parameters.0);
            assert!(
                slice(expected.parameters).starts_with(b"(")
                    && slice(expected.parameters).ends_with(b")")
            );
            assert!(
                slice((expected.parameters.1, expected.object.0))
                    .windows(2)
                    .any(|pair| pair == b"=>")
            );
            assert!(
                slice(expected.object).starts_with(b"{") && slice(expected.object).ends_with(b"}")
            );
            assert_eq!(expected.value.1, expected.object.1);
            assert_eq!(expected.object.1, expected.full.1);
            if let Some(range) = expected.type_parameters {
                assert!(slice(range).starts_with(b"<") && slice(range).ends_with(b">"));
                assert!(expected.written.1 <= range.0 && range.1 <= expected.value.0);
            } else {
                assert!(expected.binders.is_empty());
            }
            let full = at(expected.full);
            let written = at(expected.written);
            let selected = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(
                selected.len(),
                1,
                "actual TypeAlias own Definition {} in {}",
                expected.name,
                case.path
            );
            let site = selected[0];
            assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
            assert_eq!(
                site.syntactic_text_hash,
                content_hash(expected.name.as_bytes())
            );
            assert_eq!(site.evidence.source.as_ref(), Some(&full));
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("the written TypeAlias Definition resolves to its actual Entity")
            };
            let selected = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            let alias = selected[0];
            assert_eq!(alias.kind, EntityKind::TypeAlias);
            assert_eq!(alias.language, "typescript");
            assert_eq!(alias.canonical_name, expected.name);
            assert_eq!(alias.repository, receipt.repository);
            assert_eq!(alias.generation, receipt.generation);
            assert_eq!(alias.evidence.source.as_ref(), Some(&full));
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = alias.container else {
                panic!("the TypeAlias retains its actual materialized container")
            };
            assert_ne!(parent, symbol);
            assert_eq!(parent, module.id);
            assert_eq!(site.enclosing, Some(parent));
            let mut ancestors = std::collections::BTreeSet::new();
            let mut current = parent;
            loop {
                assert!(
                    ancestors.insert(current),
                    "actual TypeAlias entity ancestry is acyclic"
                );
                assert!(ancestors.len() <= doc.entities.len());
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == current)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let ancestor = selected[0];
                assert_eq!(ancestor.language, "typescript");
                let source = ancestor.evidence.source.as_ref().unwrap();
                assert_eq!(source.repository(), receipt.repository);
                assert_eq!(source.generation(), receipt.generation);
                assert_eq!(source.span().file(), file.id);
                assert_eq!(source.content_hash(), file.content_hash);
                assert!(
                    source.span().start_byte() <= expected.full.0
                        && expected.full.1 <= source.span().end_byte()
                );
                if current == module.id {
                    assert_eq!(
                        ancestor.container,
                        Some(rootlight_ir::ContainerRef::File(file.id))
                    );
                    break;
                }
                let Some(rootlight_ir::ContainerRef::Entity(next)) = ancestor.container else {
                    panic!("actual TypeAlias ancestry reaches its own full-file Module")
                };
                current = next;
            }
            let contains = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&full)
                })
                .collect::<Vec<_>>();
            assert_eq!(contains.len(), 1, "native FULL TypeAlias parent Contains");
            assert!(aliases.insert(symbol));
            assert!(owner_definitions.insert(site.id));
            assert!(owner_relations.insert(contains[0].id));
            // Function-type scopes stay native inputs; an alias does not acquire their callable header.
            for envelope in &lexical {
                let evidence = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                assert!(
                    !(evidence.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                        && evidence.subject() == rootlight_ir::FactRef::Entity(symbol)),
                    "a TypeAlias has no donated callable Signature"
                );
            }
            let explain = service
                .symbol_explain(receipt.generation, symbol, &deadline())
                .unwrap();
            assert!(explain.data.execution.is_complete());
            assert_eq!(explain.data.entity.id, symbol);
            assert_eq!(explain.data.entity.kind, EntityKind::TypeAlias);
            assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
            assert_eq!(explain.data.entity.container, alias.container);
            let selected = explain
                .data
                .occurrences
                .iter()
                .filter(|occurrence| {
                    occurrence.role == OccurrenceRole::Definition && occurrence.source == written
                })
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].id, site.id);
            assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
            assert_eq!(selected[0].enclosing, Some(parent));
            let selected = explain
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].id, contains[0].id);
            assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
            owner_frames.push((case_index, symbol));
        }
        assert_eq!(modules.len(), 3);
        assert_eq!(aliases.len(), 3);
        assert_eq!(owner_definitions.len(), 3);
        assert_eq!(owner_relations.len(), 3);
        let mut generic_binders = std::collections::BTreeSet::new();
        let mut generic_definitions = std::collections::BTreeSet::new();
        let mut generic_relations = std::collections::BTreeSet::new();
        let mut generic_uses = std::collections::BTreeSet::new();
        for &(case_index, alias) in &owner_frames {
            let case = &cases[case_index];
            let file = doc
                .files
                .iter()
                .find(|file| file.path == case.path)
                .unwrap();
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            for binder in case.alias.binders {
                let full = at(binder.full);
                let written = at(binder.written);
                assert_eq!(
                    &case.raw[usize::try_from(binder.written.0).unwrap()
                        ..usize::try_from(binder.written.1).unwrap()],
                    binder.name.as_bytes()
                );
                let selected = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    selected.len(),
                    1,
                    "existing own generic binder {}",
                    binder.name
                );
                let site = selected[0];
                assert_eq!(site.syntax_kind, "typescript.type_identifier.definition");
                assert_eq!(
                    site.syntactic_text_hash,
                    content_hash(binder.name.as_bytes())
                );
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(alias));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("an existing generic binder resolves to its actual TypeParameter")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let entity = selected[0];
                assert_eq!(entity.kind, EntityKind::TypeParameter);
                assert_eq!(entity.canonical_name, binder.name);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(alias))
                );
                let contains = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(alias)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(contains.len(), 1);
                assert!(generic_binders.insert(symbol));
                assert!(generic_definitions.insert(site.id));
                assert!(generic_relations.insert(contains[0].id));
                for &range in binder.uses {
                    assert_eq!(
                        &case.raw
                            [usize::try_from(range.0).unwrap()..usize::try_from(range.1).unwrap()],
                        binder.name.as_bytes()
                    );
                    let selected = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::TypeUse && site.source == at(range)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(selected.len(), 1);
                    let site = selected[0];
                    assert_eq!(
                        site.syntax_kind,
                        "typescript.type_parameter.type_use.reference"
                    );
                    assert_eq!(
                        site.syntactic_text_hash,
                        content_hash(binder.name.as_bytes())
                    );
                    assert_eq!(site.evidence.source.as_ref(), Some(&at(range)));
                    assert_eq!(
                        site.target,
                        OccurrenceTarget::Candidates {
                            symbols: vec![symbol],
                            total_count: 1,
                            completeness: rootlight_ir::CoverageStatus::Complete
                        },
                        "existing own generic TypeParameter remains available"
                    );
                    assert_eq!(site.confidence.get(), 399);
                    assert!(generic_uses.insert(site.id));
                }
            }
        }
        assert_eq!(generic_binders.len(), 6);
        assert_eq!(generic_definitions.len(), 6);
        assert_eq!(generic_relations.len(), 6);
        assert_eq!(generic_uses.len(), 7);
        // Every existing named Alias and binder is proved before the first desired return member.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(case_index, parent) in &owner_frames {
            let case = &cases[case_index];
            let expected = &case.alias;
            let file = doc
                .files
                .iter()
                .find(|file| file.path == case.path)
                .unwrap();
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            for &(name, full_span, name_span) in expected.properties {
                assert!(expected.object.0 <= full_span.0 && full_span.1 <= expected.object.1);
                let full = at(full_span);
                let written = at(name_span);
                assert_eq!(
                    &case.raw[usize::try_from(name_span.0).unwrap()
                        ..usize::try_from(name_span.1).unwrap()],
                    name.as_bytes()
                );
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "one exact written Field Definition for {name} in {}",
                    case.path
                );
                let site = sites[0];
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(parent));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("the written Field Definition resolves to its actual Entity")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let entity = selected[0];
                assert_eq!(entity.kind, EntityKind::Field);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                assert!(!aliases.contains(&symbol));
                assert!(fields.insert(symbol));
                assert!(definitions.insert(site.id));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    edges.len(),
                    1,
                    "native Contains keeps exact Field/{name} source"
                );
                assert!(relations.insert(edges[0].id));
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(explain.data.entity.id, symbol);
                assert_eq!(explain.data.entity.kind, EntityKind::Field);
                assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    explain.data.entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                let selected = explain
                    .data
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, site.id);
                assert_eq!(selected[0].source, written);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                assert_eq!(selected[0].enclosing, Some(parent));
                assert_eq!(selected[0].target, OccurrenceTarget::Resolved { symbol });
                let selected = explain
                    .data
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, edges[0].id);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                references.extend([written, full]);
            }
        }
        assert_eq!(fields.len(), 12);
        assert_eq!(definitions.len(), 12);
        assert_eq!(relations.len(), 12);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 24);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            let file = doc
                .files
                .iter()
                .find(|file| file.id == reference.span().file())
                .unwrap();
            let case = cases.iter().find(|case| case.path == file.path).unwrap();
            assert_eq!(
                chunk.bytes,
                case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        (
            modules,
            aliases,
            owner_definitions,
            owner_relations,
            generic_binders,
            generic_definitions,
            generic_relations,
            generic_uses,
            observables,
            fields,
            definitions,
            relations,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for case in cases {
        let path = source.path().join(case.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, case.raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_interface_field_function_return_properties_keep_outer_fields_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenDeclaration = (&'static str, ByteRange, ByteRange);
    struct WrittenOuter {
        declaration: WrittenDeclaration,
        annotation: ByteRange,
        function_type: ByteRange,
        parameters: ByteRange,
        object: ByteRange,
        optional: bool,
        properties: &'static [WrittenDeclaration],
    }
    struct SourceFixture {
        path: &'static str,
        raw: &'static [u8],
        bytes: usize,
        crlf: usize,
        interface: WrittenDeclaration,
        fields: &'static [WrittenOuter],
    }
    let cases: &[SourceFixture] = &[
        SourceFixture {
            path: "src/types/global-api.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_interface_field_function_return_properties/src/types/global-api.ts"
            ),
            bytes: 1099,
            crlf: 37,
            interface: ("GlobalAPI", (112, 1097), (122, 131)),
            fields: &[WrittenOuter {
                declaration: ("compile", (654, 751), (654, 661)),
                annotation: (661, 751),
                function_type: (663, 751),
                parameters: (663, 681),
                object: (685, 751),
                optional: false,
                properties: &[
                    ("render", (692, 708), (692, 698)),
                    ("staticRenderFns", (714, 746), (714, 729)),
                ],
            }],
        },
        SourceFixture {
            path: "types/test/v3/define-component-test.tsx",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_interface_properties/types/test/v3/define-component-test.tsx"
            ),
            bytes: 31512,
            crlf: 1227,
            interface: ("ExpectedProps", (493, 1334), (503, 516)),
            fields: &[
                WrittenOuter {
                    declaration: ("ff", (814, 859), (814, 816)),
                    annotation: (817, 859),
                    function_type: (819, 859),
                    parameters: (819, 841),
                    object: (845, 859),
                    optional: true,
                    properties: &[("a", (847, 857), (847, 848))],
                },
                WrittenOuter {
                    declaration: ("eee", (916, 940), (916, 919)),
                    annotation: (919, 940),
                    function_type: (921, 940),
                    parameters: (921, 923),
                    object: (927, 940),
                    optional: false,
                    properties: &[("a", (929, 938), (929, 930))],
                },
                WrittenOuter {
                    declaration: ("fff", (946, 991), (946, 949)),
                    annotation: (949, 991),
                    function_type: (951, 991),
                    parameters: (951, 973),
                    object: (977, 991),
                    optional: false,
                    properties: &[("a", (979, 989), (979, 980))],
                },
                WrittenOuter {
                    declaration: ("ffff", (1039, 1085), (1039, 1043)),
                    annotation: (1043, 1085),
                    function_type: (1045, 1085),
                    parameters: (1045, 1067),
                    object: (1071, 1085),
                    optional: false,
                    properties: &[("a", (1073, 1083), (1073, 1074))],
                },
            ],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        assert_eq!(cases.iter().map(|case| case.bytes).sum::<usize>(), 32611);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let lexical = logical_lexical_envelopes(doc);
        let mut modules = std::collections::BTreeSet::new();
        let mut interfaces = std::collections::BTreeSet::new();
        let mut interface_definitions = std::collections::BTreeSet::new();
        let mut interface_relations = std::collections::BTreeSet::new();
        let mut outer_fields = std::collections::BTreeSet::new();
        let mut outer_definitions = std::collections::BTreeSet::new();
        let mut outer_relations = std::collections::BTreeSet::new();
        let mut observables = std::collections::BTreeSet::new();
        let mut outer_frames = Vec::new();
        let mut owner_references = Vec::new();
        for (case_index, case) in cases.iter().enumerate() {
            assert_eq!(case.raw.len(), case.bytes, "whole original {}", case.path);
            assert_eq!(
                case.raw.windows(2).filter(|pair| *pair == b"\r\n").count(),
                case.crlf
            );
            let records = doc
                .files
                .iter()
                .filter(|file| file.path == case.path)
                .collect::<Vec<_>>();
            assert_eq!(records.len(), 1);
            let file = records[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(case.bytes).unwrap());
            assert_eq!(file.content_hash, content_hash(case.raw));
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let slice = |range: ByteRange| {
                &case.raw[usize::try_from(range.0).unwrap()..usize::try_from(range.1).unwrap()]
            };
            let whole = at((0, u64::try_from(case.bytes).unwrap()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, case.raw);
            let selected = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1, "one full-source Module");
            let module = selected[0];
            assert_eq!(module.language, "typescript");
            assert_eq!(module.canonical_name, case.path);
            assert_eq!(
                module.container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            assert!(modules.insert(module.id));
            let imports = doc
                .occurrences
                .iter()
                .filter(|site| site.file == file.id && site.role == OccurrenceRole::ImportUse)
                .collect::<Vec<_>>();
            assert!(
                !imports.is_empty(),
                "whole-source imports remain observable"
            );
            for site in imports {
                assert_eq!(site.source.repository(), receipt.repository);
                assert_eq!(site.source.generation(), receipt.generation);
                assert_eq!(site.source.span().file(), file.id);
                assert_eq!(site.source.content_hash(), file.content_hash);
                assert!(site.source.span().start_byte() < site.source.span().end_byte());
                assert!(site.source.span().end_byte() <= u64::try_from(case.bytes).unwrap());
                assert!(observables.insert(site.id));
            }
            let binding = |name: &str,
                           kind,
                           full_span: ByteRange,
                           name_span: ByteRange,
                           expected_parent: Option<SymbolId>,
                           label: &str| {
                let full = at(full_span);
                let written = at(name_span);
                assert_eq!(slice(name_span), name.as_bytes());
                assert!(full_span.0 <= name_span.0 && name_span.1 <= full_span.1);
                let selected = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    selected.len(),
                    1,
                    "one actual {kind:?} own Definition {name} in {}",
                    case.path
                );
                let site = selected[0];
                assert_eq!(site.syntax_kind, label);
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("a written carrier Definition resolves to its actual Entity")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let entity = selected[0];
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.repository, receipt.repository);
                assert_eq!(entity.generation, receipt.generation);
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                    panic!("a carrier retains its actual materialized Entity container")
                };
                assert_ne!(symbol, parent);
                if let Some(expected_parent) = expected_parent {
                    assert_eq!(parent, expected_parent);
                }
                assert_eq!(site.enclosing, Some(parent));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1, "native FULL carrier Contains");
                let mut ancestors = std::collections::BTreeSet::new();
                let mut current = parent;
                loop {
                    assert!(
                        ancestors.insert(current),
                        "actual carrier ancestry is acyclic"
                    );
                    assert!(ancestors.len() <= doc.entities.len());
                    let selected = doc
                        .entities
                        .iter()
                        .filter(|ancestor| ancestor.id == current)
                        .collect::<Vec<_>>();
                    assert_eq!(selected.len(), 1);
                    let ancestor = selected[0];
                    assert_eq!(ancestor.language, "typescript");
                    let source = ancestor.evidence.source.as_ref().unwrap();
                    assert_eq!(source.repository(), receipt.repository);
                    assert_eq!(source.generation(), receipt.generation);
                    assert_eq!(source.span().file(), file.id);
                    assert_eq!(source.content_hash(), file.content_hash);
                    assert!(
                        source.span().start_byte() <= full_span.0
                            && full_span.1 <= source.span().end_byte()
                    );
                    if current == module.id {
                        assert_eq!(
                            ancestor.container,
                            Some(rootlight_ir::ContainerRef::File(file.id))
                        );
                        break;
                    }
                    let Some(rootlight_ir::ContainerRef::Entity(next)) = ancestor.container else {
                        panic!("actual carrier ancestry reaches its own full-source Module")
                    };
                    current = next;
                }
                (symbol, site.id, edges[0].id)
            };
            let (interface_name, interface_full, interface_name_span) = case.interface;
            assert!(slice(interface_full).starts_with(b"interface "));
            let (interface, definition, relation) = binding(
                interface_name,
                EntityKind::Interface,
                interface_full,
                interface_name_span,
                None,
                "typescript.type_identifier.definition",
            );
            assert!(interfaces.insert(interface));
            assert!(interface_definitions.insert(definition));
            assert!(interface_relations.insert(relation));
            owner_references.extend([at(interface_name_span), at(interface_full)]);
            for (outer_index, outer) in case.fields.iter().enumerate() {
                let (name, full_span, name_span) = outer.declaration;
                assert!(interface_full.0 < full_span.0 && full_span.1 < interface_full.1);
                assert_eq!(full_span.0, name_span.0);
                assert_eq!(
                    slice((name_span.1, outer.annotation.0)),
                    if outer.optional { &b"?"[..] } else { &b""[..] }
                );
                assert_eq!(
                    std::str::from_utf8(slice((outer.annotation.0, outer.function_type.0)))
                        .unwrap()
                        .trim(),
                    ":"
                );
                assert_eq!(outer.function_type.0, outer.parameters.0);
                assert!(slice(outer.parameters).starts_with(b"("));
                assert!(slice(outer.parameters).ends_with(b")"));
                assert_eq!(
                    std::str::from_utf8(slice((outer.parameters.1, outer.object.0)))
                        .unwrap()
                        .trim(),
                    "=>"
                );
                assert!(slice(outer.object).starts_with(b"{"));
                assert!(slice(outer.object).ends_with(b"}"));
                assert_eq!(outer.annotation.1, full_span.1);
                assert_eq!(outer.function_type.1, full_span.1);
                assert_eq!(outer.object.1, full_span.1);
                let (symbol, definition, relation) = binding(
                    name,
                    EntityKind::Field,
                    full_span,
                    name_span,
                    Some(interface),
                    "typescript.property_identifier.definition",
                );
                assert!(outer_fields.insert(symbol));
                assert!(outer_definitions.insert(definition));
                assert!(outer_relations.insert(relation));
                assert_ne!(symbol, interface);
                // Native owns raw Scope proof; durable Field evidence must not acquire a callable Signature.
                for envelope in &lexical {
                    let evidence =
                        rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                    assert!(
                        !(evidence.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                            && evidence.subject() == rootlight_ir::FactRef::Entity(symbol)),
                        "an outer Field has no donated callable Signature"
                    );
                }
                owner_references.extend([at(name_span), at(full_span)]);
                outer_frames.push((case_index, outer_index, symbol));
            }
        }
        assert_eq!(modules.len(), 2);
        assert_eq!(interfaces.len(), 2);
        assert_eq!(interface_definitions.len(), 2);
        assert_eq!(interface_relations.len(), 2);
        assert_eq!(outer_fields.len(), 5);
        assert_eq!(outer_definitions.len(), 5);
        assert_eq!(outer_relations.len(), 5);
        assert_eq!(outer_frames.len(), 5);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                owner_references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 14);
        for (chunk, reference) in read.data.chunks.iter().zip(&owner_references) {
            assert_eq!(&chunk.reference, reference);
            let file = doc
                .files
                .iter()
                .find(|file| file.id == reference.span().file())
                .unwrap();
            let case = cases.iter().find(|case| case.path == file.path).unwrap();
            assert_eq!(
                chunk.bytes,
                case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        // All seven actual carriers and whole-source prerequisites precede the first desired return Field.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(case_index, outer_index, parent) in &outer_frames {
            let case = &cases[case_index];
            let outer = &case.fields[outer_index];
            let file = doc
                .files
                .iter()
                .find(|file| file.path == case.path)
                .unwrap();
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            for &(name, full_span, name_span) in outer.properties {
                assert!(outer.object.0 < full_span.0 && full_span.1 < outer.object.1);
                assert_eq!(
                    &case.raw[usize::try_from(name_span.0).unwrap()
                        ..usize::try_from(name_span.1).unwrap()],
                    name.as_bytes()
                );
                let full = at(full_span);
                let written = at(name_span);
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "one written return Field Definition for {name} in {}",
                    case.path
                );
                let site = sites[0];
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(parent));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("a written return Field Definition resolves to its actual Entity")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let entity = selected[0];
                assert_eq!(entity.kind, EntityKind::Field);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                assert!(!interfaces.contains(&symbol));
                assert!(!outer_fields.contains(&symbol));
                assert!(fields.insert(symbol));
                assert!(definitions.insert(site.id));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1, "native FULL return Field Contains");
                assert!(relations.insert(edges[0].id));
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(explain.data.entity.id, symbol);
                assert_eq!(explain.data.entity.kind, EntityKind::Field);
                assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    explain.data.entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                let selected = explain
                    .data
                    .occurrences
                    .iter()
                    .filter(|occurrence| occurrence.role == OccurrenceRole::Definition)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, site.id);
                assert_eq!(selected[0].source, written);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                assert_eq!(selected[0].enclosing, Some(parent));
                assert_eq!(selected[0].target, OccurrenceTarget::Resolved { symbol });
                let selected = explain
                    .data
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, edges[0].id);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                references.extend([written, full]);
            }
        }
        assert_eq!(fields.len(), 6);
        assert_eq!(definitions.len(), 6);
        assert_eq!(relations.len(), 6);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 12);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            let file = doc
                .files
                .iter()
                .find(|file| file.id == reference.span().file())
                .unwrap();
            let case = cases.iter().find(|case| case.path == file.path).unwrap();
            assert_eq!(
                chunk.bytes,
                case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        (
            modules,
            interfaces,
            interface_definitions,
            interface_relations,
            outer_fields,
            outer_definitions,
            outer_relations,
            observables,
            fields,
            definitions,
            relations,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for case in cases {
        let path = source.path().join(case.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, case.raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_parameter_intersection_properties_keep_actual_named_owners_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenProperty = (&'static str, ByteRange, ByteRange);
    struct WrittenParameter {
        name: &'static str,
        written: ByteRange,
        full: ByteRange,
        written_source: &'static str,
        annotation: ByteRange,
        intersection: ByteRange,
        object: ByteRange,
        formal: ByteRange,
        callable: ByteRange,
        named_callable: (&'static str, ByteRange),
        optional: bool,
        properties: &'static [WrittenProperty],
    }
    struct SourceFixture {
        path: &'static str,
        raw: &'static [u8],
        bytes: usize,
        crlf: usize,
        parameters: &'static [WrittenParameter],
    }
    let cases: &[SourceFixture] = &[
        SourceFixture {
            path: "packages/compiler-sfc/src/babelUtils.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_intersection_properties/packages/compiler-sfc/src/babelUtils.ts"
            ),
            bytes: 11162,
            crlf: 423,
            parameters: &[WrittenParameter {
                name: "node",
                written: (5625, 5629),
                full: (5625, 5664),
                written_source: "node: Node & { scopeIds?: Set<string> }",
                annotation: (5629, 5664),
                intersection: (5631, 5664),
                object: (5638, 5664),
                formal: (5620, 5726),
                callable: (5592, 5976),
                named_callable: ("markScopeIdentifier", (5601, 5620)),
                optional: false,
                properties: &[("scopeIds", (5640, 5662), (5640, 5648))],
            }],
        },
        SourceFixture {
            path: "packages/server-renderer/test/compile-with-webpack.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_intersection_properties/packages/server-renderer/test/compile-with-webpack.ts"
            ),
            bytes: 1963,
            crlf: 73,
            parameters: &[WrittenParameter {
                name: "options",
                written: (1256, 1263),
                full: (1256, 1304),
                written_source: "options?: RenderOptions & { asBundle?: boolean }",
                annotation: (1264, 1304),
                intersection: (1266, 1304),
                object: (1282, 1304),
                formal: (1234, 1307),
                callable: (1192, 1961),
                named_callable: ("createWebpackBundleRenderer", (1207, 1234)),
                optional: true,
                properties: &[("asBundle", (1284, 1302), (1284, 1292))],
            }],
        },
        SourceFixture {
            path: "src/platforms/web/runtime/components/transition-group.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_intersection_properties/src/platforms/web/runtime/components/transition-group.ts"
            ),
            bytes: 6549,
            crlf: 204,
            parameters: &[WrittenParameter {
                name: "c",
                written: (5837, 5838),
                full: (5837, 5909),
                written_source: "c: VNodeWithData & { elm?: { _moveCb?: Function; _enterCb?: Function } }",
                annotation: (5838, 5909),
                intersection: (5840, 5909),
                object: (5856, 5909),
                formal: (5832, 5912),
                callable: (5809, 6079),
                named_callable: ("callPendingCbs", (5818, 5832)),
                optional: false,
                properties: &[("elm", (5858, 5907), (5858, 5861))],
            }],
        },
        SourceFixture {
            path: "types/v3-define-component.d.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_generic_type_parameter_uses/v3-define-component.d.ts"
            ),
            bytes: 5023,
            crlf: 201,
            parameters: &[
                WrittenParameter {
                    name: "options",
                    written: (2006, 2013),
                    full: (2006, 2179),
                    written_source: "options: { functional?: never } & ComponentOptionsWithoutProps<\r\n    {},\r\n    RawBindings,\r\n    D,\r\n    C,\r\n    M,\r\n    Mixin,\r\n    Extends,\r\n    Emits,\r\n    EmitsNames\r\n  >",
                    annotation: (2013, 2179),
                    intersection: (2015, 2179),
                    object: (2015, 2037),
                    formal: (2001, 2182),
                    callable: (1674, 2248),
                    named_callable: ("defineComponent", (1683, 1698)),
                    optional: false,
                    properties: &[("functional", (2017, 2035), (2017, 2027))],
                },
                WrittenParameter {
                    name: "options",
                    written: (2867, 2874),
                    full: (2867, 3049),
                    written_source: "options: { functional?: never } & ComponentOptionsWithArrayProps<\r\n    PropNames,\r\n    RawBindings,\r\n    D,\r\n    C,\r\n    M,\r\n    Mixin,\r\n    Extends,\r\n    Emits,\r\n    EmitsNames\r\n  >",
                    annotation: (2874, 3049),
                    intersection: (2876, 3049),
                    object: (2876, 2898),
                    formal: (2862, 3052),
                    callable: (2430, 3181),
                    named_callable: ("defineComponent", (2439, 2454)),
                    optional: false,
                    properties: &[("functional", (2878, 2896), (2878, 2888))],
                },
            ],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(doc.files.len(), 4);
        assert_eq!(cases.iter().map(|case| case.bytes).sum::<usize>(), 24697);
        let mut module_ids = std::collections::BTreeSet::new();
        let mut function_ids = std::collections::BTreeSet::new();
        let mut parameter_ids = std::collections::BTreeSet::new();
        let mut parameter_definitions = std::collections::BTreeSet::new();
        let mut parameter_contains = std::collections::BTreeSet::new();
        let mut signatures = std::collections::BTreeSet::new();
        let mut existing_observables = std::collections::BTreeSet::new();
        let mut owner_frames = Vec::new();
        let mut required_properties = 0;
        let mut optional_properties = 0;
        for (case_index, case) in cases.iter().enumerate() {
            assert_eq!(case.raw.len(), case.bytes, "whole original {}", case.path);
            assert_eq!(
                case.raw.windows(2).filter(|pair| *pair == b"\r\n").count(),
                case.crlf
            );
            let slice = |range: ByteRange| {
                &case.raw[usize::try_from(range.0).unwrap()..usize::try_from(range.1).unwrap()]
            };
            let files = doc
                .files
                .iter()
                .filter(|file| file.path == case.path)
                .collect::<Vec<_>>();
            assert_eq!(files.len(), 1);
            let file = files[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(case.bytes).unwrap());
            assert_eq!(file.content_hash, content_hash(case.raw));
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let whole = at((0, u64::try_from(case.bytes).unwrap()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, case.raw);
            let modules = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(modules.len(), 1);
            let module = modules[0];
            assert_eq!(module.canonical_name, case.path);
            assert_eq!(
                module.container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            assert!(module_ids.insert(module.id));
            let imports = doc
                .occurrences
                .iter()
                .filter(|site| site.file == file.id && site.role == OccurrenceRole::ImportUse)
                .collect::<Vec<_>>();
            assert!(
                !imports.is_empty(),
                "whole-source imports remain observable in {}",
                case.path
            );
            for site in imports {
                assert_eq!(site.source.repository(), receipt.repository);
                assert_eq!(site.source.generation(), receipt.generation);
                assert_eq!(site.source.content_hash(), file.content_hash);
                assert_eq!(site.source.span().file(), file.id);
                assert!(site.source.span().start_byte() < site.source.span().end_byte());
                assert!(site.source.span().end_byte() <= u64::try_from(case.bytes).unwrap());
                assert!(existing_observables.insert(site.id));
            }
            let mut owner_references = Vec::new();
            for (parameter_index, parameter) in case.parameters.iter().enumerate() {
                assert_eq!(slice(parameter.written), parameter.name.as_bytes());
                assert_eq!(parameter.written.0, parameter.full.0);
                assert!(parameter.written.1 <= parameter.annotation.0);
                assert!(slice(parameter.annotation).starts_with(b":"));
                assert_eq!(
                    slice((parameter.written.1, parameter.annotation.0)),
                    if parameter.optional {
                        b"?".as_slice()
                    } else {
                        b"".as_slice()
                    }
                );
                assert!(
                    slice(parameter.object).starts_with(b"{")
                        && slice(parameter.object).ends_with(b"}")
                );
                assert_eq!(slice(parameter.full), parameter.written_source.as_bytes());
                assert_eq!(parameter.full.1, parameter.annotation.1);
                assert!(parameter.annotation.0 < parameter.intersection.0);
                assert_eq!(parameter.annotation.1, parameter.intersection.1);
                assert!(parameter.intersection.0 <= parameter.object.0);
                assert!(parameter.object.1 <= parameter.intersection.1);
                assert!(slice(parameter.intersection).contains(&b'&'));
                assert!(
                    parameter.formal.0 < parameter.full.0 && parameter.full.1 < parameter.formal.1
                );
                assert!(
                    parameter.callable.0 <= parameter.formal.0
                        && parameter.formal.1 <= parameter.callable.1
                );
                assert!(
                    slice(parameter.formal).starts_with(b"(")
                        && slice(parameter.formal).ends_with(b")")
                );
                if parameter.optional {
                    optional_properties += parameter.properties.len();
                } else {
                    required_properties += parameter.properties.len();
                }
                let written = at(parameter.written);
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    definitions.len(),
                    1,
                    "actual named Parameter Definition {} at {:?}",
                    parameter.name,
                    parameter.written
                );
                let definition = definitions[0];
                assert_eq!(definition.syntax_kind, "typescript.identifier.definition");
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(parameter.name.as_bytes())
                );
                assert_eq!(definition.evidence.source.as_ref(), Some(&written));
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!(
                        "the written Parameter {} resolves to its actual Entity",
                        parameter.name
                    )
                };
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                let parameter_entity = entities[0];
                assert_eq!(parameter_entity.kind, EntityKind::Parameter);
                assert_eq!(parameter_entity.language, "typescript");
                assert_eq!(parameter_entity.canonical_name, parameter.name);
                assert_eq!(parameter_entity.repository, receipt.repository);
                assert_eq!(parameter_entity.generation, receipt.generation);
                assert_eq!(parameter_entity.evidence.source.as_ref(), Some(&written));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = parameter_entity.container
                else {
                    panic!("the actual Parameter retains its existing semantic container")
                };
                assert_eq!(definition.enclosing, Some(parent));
                assert_ne!(parent, symbol);
                let contains = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&written)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    contains.len(),
                    1,
                    "native NAME Contains for actual Parameter {}",
                    parameter.name
                );
                let mut ancestry = std::collections::BTreeSet::new();
                let mut ancestor = parent;
                loop {
                    assert!(
                        ancestry.insert(ancestor),
                        "actual Parameter ancestry is acyclic"
                    );
                    assert!(ancestry.len() <= doc.entities.len());
                    let ancestors = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == ancestor)
                        .collect::<Vec<_>>();
                    assert_eq!(ancestors.len(), 1);
                    let entity = ancestors[0];
                    assert_eq!(entity.language, "typescript");
                    let evidence = entity.evidence.source.as_ref().unwrap();
                    assert_eq!(evidence.repository(), receipt.repository);
                    assert_eq!(evidence.generation(), receipt.generation);
                    assert_eq!(evidence.span().file(), file.id);
                    assert_eq!(evidence.content_hash(), file.content_hash);
                    assert!(evidence.span().start_byte() <= parameter.full.0);
                    assert!(parameter.full.1 <= evidence.span().end_byte());
                    if ancestor == module.id {
                        assert_eq!(
                            entity.container,
                            Some(rootlight_ir::ContainerRef::File(file.id))
                        );
                        break;
                    }
                    let Some(rootlight_ir::ContainerRef::Entity(next)) = entity.container else {
                        panic!("the actual Parameter ancestry reaches its own whole-file Module")
                    };
                    ancestor = next;
                }
                // Native Scope facts are private lowering inputs; durable IR proves the actual
                // rooted Entity ancestry and authentic named-callable Signatures instead.
                {
                    let (name, name_span) = parameter.named_callable;
                    let owners = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == parent)
                        .collect::<Vec<_>>();
                    assert_eq!(owners.len(), 1);
                    let owner = owners[0];
                    assert_eq!(owner.kind, EntityKind::Function);
                    assert_eq!(owner.canonical_name, name);
                    assert_eq!(owner.language, "typescript");
                    assert_eq!(owner.repository, receipt.repository);
                    assert_eq!(owner.generation, receipt.generation);
                    assert!(function_ids.insert(owner.id));
                    let Some(rootlight_ir::ContainerRef::Entity(function_parent)) = owner.container
                    else {
                        panic!("the actual named Function retains its own rooted Entity container")
                    };
                    assert_ne!(function_parent, owner.id);
                    assert_eq!(
                        owner.evidence.source.as_ref(),
                        Some(&at(parameter.callable))
                    );
                    assert_eq!(slice(name_span), name.as_bytes());
                    let sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == at(name_span)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(sites.len(), 1);
                    assert_eq!(sites[0].syntax_kind, "typescript.identifier.definition");
                    assert_eq!(
                        sites[0].evidence.source.as_ref(),
                        Some(&at(parameter.callable))
                    );
                    assert_eq!(
                        sites[0].target,
                        OccurrenceTarget::Resolved { symbol: parent }
                    );
                    assert_eq!(sites[0].enclosing, Some(function_parent));
                    assert!(existing_observables.insert(sites[0].id));
                    let function_contains = doc
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(function_parent)
                                && edge.object == RelationEndpoint::Entity(parent)
                                && edge.evidence.source.as_ref() == Some(&at(parameter.callable))
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        function_contains.len(),
                        1,
                        "one actual FULL Function Contains for {name}"
                    );
                    assert!(existing_observables.insert(function_contains[0].id));
                    owner_references.extend([
                        at(parameter.written),
                        at(parameter.full),
                        at(name_span),
                        at(parameter.callable),
                    ]);
                    let mut own_signatures = std::collections::BTreeSet::new();
                    for envelope in logical_lexical_envelopes(doc) {
                        let signature =
                            rootlight_ir::decode_lexical_evidence_envelope(&envelope).unwrap();
                        if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                            && signature.subject() == rootlight_ir::FactRef::Entity(parent)
                        {
                            assert!(!signature.is_truncated());
                            assert_eq!(
                                signature.text(),
                                std::str::from_utf8(slice(parameter.formal)).unwrap()
                            );
                            assert_eq!(
                                signature.complete_text_hash(),
                                content_hash(slice(parameter.formal))
                            );
                            assert_eq!(envelope.repository, receipt.repository);
                            assert_eq!(envelope.generation, receipt.generation);
                            assert_eq!(
                                envelope.evidence.source.as_ref(),
                                Some(&at(parameter.formal))
                            );
                            assert!(own_signatures.insert(envelope.id));
                            assert!(signatures.insert(envelope.id));
                        }
                    }
                    assert_eq!(
                        own_signatures.len(),
                        1,
                        "one authentic own formal Signature for {name}"
                    );
                }
                assert!(
                    parameter_ids.insert(symbol),
                    "same-name Parameters retain their distinct actual scope identities"
                );
                assert!(parameter_definitions.insert(definition.id));
                assert!(parameter_contains.insert(contains[0].id));
                owner_frames.push((case_index, parameter_index, symbol));
            }
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    owner_references.clone(),
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), owner_references.len());
            for (chunk, reference) in read.data.chunks.iter().zip(&owner_references) {
                assert_eq!(&chunk.reference, reference);
                assert_eq!(
                    chunk.bytes,
                    slice((reference.span().start_byte(), reference.span().end_byte()))
                );
            }
        }
        assert_eq!(module_ids.len(), 4);
        assert_eq!(parameter_ids.len(), 5);
        assert_eq!(parameter_definitions.len(), 5);
        assert_eq!(parameter_contains.len(), 5);
        assert_eq!(signatures.len(), 5);
        assert_eq!((required_properties, optional_properties), (4, 1));
        assert_eq!(function_ids.len(), 5);
        // Carrier failures remain diagnostic: all five Parameters and Functions precede scopeIds.
        let mut field_ids = std::collections::BTreeSet::new();
        let mut field_definitions = std::collections::BTreeSet::new();
        let mut field_contains = std::collections::BTreeSet::new();
        for (case_index, case) in cases.iter().enumerate() {
            let file = doc
                .files
                .iter()
                .find(|file| file.path == case.path)
                .unwrap();
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let mut references = Vec::new();
            for &(frame_case, parameter_index, parameter) in &owner_frames {
                if frame_case != case_index {
                    continue;
                }
                let owner = &case.parameters[parameter_index];
                for &(name, full_span, name_span) in owner.properties {
                    assert!(owner.object.0 < full_span.0 && full_span.1 < owner.object.1);
                    assert!(full_span.0 <= name_span.0 && name_span.1 <= full_span.1);
                    let full = at(full_span);
                    let written = at(name_span);
                    assert_eq!(
                        &case.raw[usize::try_from(name_span.0).unwrap()
                            ..usize::try_from(name_span.1).unwrap()],
                        name.as_bytes()
                    );
                    let sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        sites.len(),
                        1,
                        "one exact written Field Definition for {name} in {}",
                        case.path
                    );
                    let site = sites[0];
                    assert_eq!(
                        site.syntax_kind,
                        "typescript.parameter_field.property_identifier.definition"
                    );
                    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                    assert_eq!(site.evidence.source.as_ref(), Some(&full));
                    assert_eq!(site.enclosing, Some(parameter));
                    let OccurrenceTarget::Resolved { symbol } = site.target else {
                        panic!(
                            "the written member {name} resolves to its actual Parameter-owned Field"
                        )
                    };
                    let entities = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == symbol)
                        .collect::<Vec<_>>();
                    assert_eq!(entities.len(), 1);
                    let entity = entities[0];
                    assert_eq!(entity.kind, EntityKind::Field);
                    assert_eq!(entity.language, "typescript");
                    assert_eq!(entity.canonical_name, name);
                    assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                    assert_eq!(
                        entity.container,
                        Some(rootlight_ir::ContainerRef::Entity(parameter))
                    );
                    assert!(!parameter_ids.contains(&symbol));
                    let contains = doc
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(parameter)
                                && edge.object == RelationEndpoint::Entity(symbol)
                                && edge.evidence.source.as_ref() == Some(&full)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        contains.len(),
                        1,
                        "native FULL Field-to-Parameter Contains for {name}"
                    );
                    assert!(field_ids.insert(symbol));
                    assert!(field_definitions.insert(site.id));
                    assert!(field_contains.insert(contains[0].id));
                    let explain = service
                        .symbol_explain(receipt.generation, symbol, &deadline())
                        .unwrap();
                    assert!(explain.data.execution.is_complete());
                    assert_eq!(explain.data.entity.id, symbol);
                    assert_eq!(explain.data.entity.kind, EntityKind::Field);
                    assert_eq!(
                        explain.data.entity.container,
                        Some(rootlight_ir::ContainerRef::Entity(parameter))
                    );
                    assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                    let definitions = explain
                        .data
                        .occurrences
                        .iter()
                        .filter(|entry| entry.role == OccurrenceRole::Definition)
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1);
                    assert_eq!(definitions[0].id, site.id);
                    assert_eq!(definitions[0].source, written);
                    assert_eq!(definitions[0].evidence.source.as_ref(), Some(&full));
                    assert_eq!(definitions[0].enclosing, Some(parameter));
                    assert_eq!(definitions[0].target, OccurrenceTarget::Resolved { symbol });
                    let selected = explain
                        .data
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(parameter)
                                && edge.object == RelationEndpoint::Entity(symbol)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(selected.len(), 1);
                    assert_eq!(selected[0].id, contains[0].id);
                    assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                    references.extend([written, full]);
                }
            }
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    references.clone(),
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), references.len());
            for (chunk, reference) in read.data.chunks.iter().zip(&references) {
                assert_eq!(&chunk.reference, reference);
                assert_eq!(
                    chunk.bytes,
                    case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                        ..usize::try_from(reference.span().end_byte()).unwrap()]
                );
            }
        }
        assert_eq!(field_ids.len(), 5);
        assert_eq!(field_definitions.len(), 5);
        assert_eq!(field_contains.len(), 5);
        (
            module_ids,
            function_ids,
            parameter_ids,
            parameter_definitions,
            parameter_contains,
            signatures,
            existing_observables,
            owner_frames,
            field_ids,
            field_definitions,
            field_contains,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for case in cases {
        let path = source.path().join(case.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, case.raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_function_return_operator_properties_keep_actual_function_owners_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenProperty = (&'static str, ByteRange, ByteRange);
    type WrittenCall = (&'static str, ByteRange, ByteRange);
    struct WrittenFunction {
        name: &'static str,
        full: ByteRange,
        written: ByteRange,
        parameters: ByteRange,
        return_type: ByteRange,
        body: Option<ByteRange>,
        object: ByteRange,
        operator: ByteRange,
        operator_source: &'static [u8],
        properties: &'static [WrittenProperty],
    }
    struct SourceFixture {
        path: &'static str,
        raw: &'static [u8],
        bytes: usize,
        crlf: usize,
        functions: &'static [WrittenFunction],
        calls: &'static [WrittenCall],
    }
    let cases: &[SourceFixture] = &[
        SourceFixture {
            path: "src/core/instance/render-helpers/resolve-scoped-slots.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_return_operator_properties/src/core/instance/render-helpers/resolve-scoped-slots.ts"
            ),
            bytes: 880,
            crlf: 30,
            functions: &[WrittenFunction {
                name: "resolveScopedSlots",
                full: (98, 878),
                written: (107, 125),
                parameters: (125, 277),
                return_type: (277, 329),
                body: Some((330, 878)),
                object: (279, 299),
                operator: (279, 329),
                operator_source: b"{ $stable: boolean } & { [key: string]: Function }",
                properties: &[("$stable", (281, 297), (281, 288))],
            }],
            calls: &[
                ("isArray", (453, 460), (453, 466)),
                ("resolveScopedSlots", (477, 495), (477, 522)),
            ],
        },
        SourceFixture {
            path: "src/v3/currentInstance.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_return_operator_properties/src/v3/currentInstance.ts"
            ),
            bytes: 729,
            crlf: 23,
            functions: &[WrittenFunction {
                name: "getCurrentInstance",
                full: (404, 523),
                written: (413, 431),
                parameters: (431, 433),
                return_type: (433, 462),
                body: Some((463, 523)),
                object: (435, 455),
                operator: (435, 462),
                operator_source: b"{ proxy: Component } | null",
                properties: &[("proxy", (437, 453), (437, 442))],
            }],
            calls: &[],
        },
        SourceFixture {
            path: "types/v3-manual-apis.d.ts",
            raw: include_bytes!(
                "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_return_operator_properties/types/v3-manual-apis.d.ts"
            ),
            bytes: 354,
            crlf: 10,
            functions: &[WrittenFunction {
                name: "getCurrentInstance",
                full: (104, 156),
                written: (113, 131),
                parameters: (131, 133),
                return_type: (133, 156),
                body: None,
                object: (135, 149),
                operator: (135, 156),
                operator_source: b"{ proxy: Vue } | null",
                properties: &[("proxy", (137, 147), (137, 142))],
            }],
            calls: &[],
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(doc.files.len(), 3);
        let mut modules = std::collections::BTreeSet::new();
        let mut functions = std::collections::BTreeSet::new();
        let mut function_definitions = std::collections::BTreeSet::new();
        let mut function_relations = std::collections::BTreeSet::new();
        let mut signatures = std::collections::BTreeSet::new();
        let mut owner_frames = Vec::new();
        let mut owner_references = Vec::new();
        let mut imports = std::collections::BTreeSet::new();
        let mut calls = std::collections::BTreeSet::new();
        assert_eq!(cases.iter().map(|case| case.bytes).sum::<usize>(), 1963);
        for (case_index, case) in cases.iter().enumerate() {
            assert_eq!(
                case.raw.len(),
                case.bytes,
                "whole unchanged original {}",
                case.path
            );
            assert_eq!(
                case.raw.windows(2).filter(|pair| *pair == b"\r\n").count(),
                case.crlf
            );
            let records = doc
                .files
                .iter()
                .filter(|file| file.path == case.path)
                .collect::<Vec<_>>();
            assert_eq!(records.len(), 1);
            let file = records[0];
            assert_eq!(file.language, "typescript");
            assert_eq!(file.byte_length, u64::try_from(case.bytes).unwrap());
            assert_eq!(file.content_hash, content_hash(case.raw));
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            let whole = at((0, u64::try_from(case.bytes).unwrap()));
            assert_eq!(file.evidence.source.as_ref(), Some(&whole));
            let read = service
                .source_read_with_options_and_budget(
                    receipt.generation,
                    vec![whole.clone()],
                    SourceReadOptions::new()
                        .with_encoding(SourceEncoding::Bytes)
                        .with_context_lines_before(0)
                        .with_context_lines_after(0),
                    FirstSliceBudget::default(),
                    &deadline(),
                )
                .unwrap();
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), 1);
            assert_eq!(read.data.chunks[0].reference, whole);
            assert_eq!(read.data.chunks[0].bytes, case.raw);
            let selected_modules = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref() == Some(&whole)
                })
                .collect::<Vec<_>>();
            assert_eq!(selected_modules.len(), 1);
            let module = selected_modules[0];
            assert_eq!(module.canonical_name, case.path);
            assert_eq!(
                module.container,
                Some(rootlight_ir::ContainerRef::File(file.id))
            );
            assert!(modules.insert(module.id));
            let imported = doc
                .occurrences
                .iter()
                .filter(|site| site.file == file.id && site.role == OccurrenceRole::ImportUse)
                .collect::<Vec<_>>();
            assert!(
                !imported.is_empty(),
                "whole-source imports remain observable"
            );
            for site in imported {
                assert_eq!(site.source.repository(), receipt.repository);
                assert_eq!(site.source.generation(), receipt.generation);
                assert_eq!(site.source.content_hash(), file.content_hash);
                assert_eq!(site.source.span().file(), file.id);
                assert!(site.source.span().start_byte() < site.source.span().end_byte());
                assert!(site.source.span().end_byte() <= u64::try_from(case.bytes).unwrap());
                assert!(imports.insert(site.id));
            }
            for &(name, written, full) in case.calls {
                let name_bytes = &case.raw
                    [usize::try_from(written.0).unwrap()..usize::try_from(written.1).unwrap()];
                assert_eq!(name_bytes, name.as_bytes());
                let full_bytes =
                    &case.raw[usize::try_from(full.0).unwrap()..usize::try_from(full.1).unwrap()];
                assert!(full_bytes.starts_with(name_bytes));
                assert_eq!(full_bytes[name_bytes.len()], b'(');
                assert!(full_bytes.ends_with(b")"));
                let observed = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::CallSite && site.source == at(written)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    observed.len(),
                    1,
                    "existing written {name} call remains observable"
                );
                assert_eq!(observed[0].syntactic_text_hash, content_hash(name_bytes));
                assert!(calls.insert(observed[0].id));
            }
            for (function_index, expected) in case.functions.iter().enumerate() {
                let full = at(expected.full);
                let written = at(expected.written);
                assert_eq!(
                    &case.raw[usize::try_from(expected.written.0).unwrap()
                        ..usize::try_from(expected.written.1).unwrap()],
                    expected.name.as_bytes()
                );
                assert_eq!(expected.written.1, expected.parameters.0);
                assert_eq!(expected.parameters.1, expected.return_type.0);
                assert!(expected.full.0 <= expected.written.0);
                assert!(expected.return_type.0 <= expected.operator.0);
                assert_eq!(expected.operator.1, expected.return_type.1);
                assert!(expected.operator.0 <= expected.object.0);
                assert!(expected.object.1 <= expected.operator.1);
                assert_eq!(
                    &case.raw[usize::try_from(expected.operator.0).unwrap()
                        ..usize::try_from(expected.operator.1).unwrap()],
                    expected.operator_source
                );
                let object = &case.raw[usize::try_from(expected.object.0).unwrap()
                    ..usize::try_from(expected.object.1).unwrap()];
                assert!(object.starts_with(b"{") && object.ends_with(b"}"));
                if let Some(body) = expected.body {
                    assert!(expected.return_type.1 <= body.0);
                    assert_eq!(body.1, expected.full.1);
                    let body_bytes = &case.raw
                        [usize::try_from(body.0).unwrap()..usize::try_from(body.1).unwrap()];
                    assert!(body_bytes.starts_with(b"{") && body_bytes.ends_with(b"}"));
                } else {
                    assert_eq!(expected.return_type.1, expected.full.1);
                }
                let parameter_bytes = &case.raw[usize::try_from(expected.parameters.0).unwrap()
                    ..usize::try_from(expected.parameters.1).unwrap()];
                assert!(parameter_bytes.starts_with(b"(") && parameter_bytes.ends_with(b")"));
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    definitions.len(),
                    1,
                    "actual Function own Definition {} in {}",
                    expected.name,
                    case.path
                );
                let site = definitions[0];
                assert_eq!(site.syntax_kind, "typescript.identifier.definition");
                assert_eq!(
                    site.syntactic_text_hash,
                    content_hash(expected.name.as_bytes())
                );
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("the written Function Definition resolves to its actual owner")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let function = selected[0];
                assert_eq!(function.kind, EntityKind::Function);
                assert_eq!(function.language, "typescript");
                assert_eq!(function.canonical_name, expected.name);
                assert_eq!(function.evidence.source.as_ref(), Some(&full));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = function.container else {
                    panic!("the Function retains its materialized semantic container")
                };
                assert_eq!(parent, module.id);
                assert_eq!(site.enclosing, Some(module.id));
                let parents = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == parent)
                    .collect::<Vec<_>>();
                assert_eq!(parents.len(), 1);
                let parent_source = parents[0].evidence.source.as_ref().unwrap();
                assert_eq!(parent_source.repository(), receipt.repository);
                assert_eq!(parent_source.generation(), receipt.generation);
                assert_eq!(parent_source.content_hash(), file.content_hash);
                assert_eq!(parent_source.span().file(), file.id);
                assert!(parent_source.span().start_byte() <= expected.full.0);
                assert!(expected.full.1 <= parent_source.span().end_byte());
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1, "native full-declaration Function Contains");
                assert!(functions.insert(symbol));
                assert!(function_definitions.insert(site.id));
                assert!(function_relations.insert(edges[0].id));
                let expected_signature = std::str::from_utf8(parameter_bytes).unwrap();
                let mut own_signatures = 0;
                for envelope in logical_lexical_envelopes(doc) {
                    let signature =
                        rootlight_ir::decode_lexical_evidence_envelope(&envelope).unwrap();
                    if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                        && signature.subject() == rootlight_ir::FactRef::Entity(symbol)
                    {
                        assert!(!signature.is_truncated());
                        assert_eq!(signature.text(), expected_signature);
                        assert_eq!(
                            signature.complete_text_hash(),
                            content_hash(parameter_bytes)
                        );
                        assert_eq!(envelope.repository, receipt.repository);
                        assert_eq!(envelope.generation, receipt.generation);
                        assert_eq!(
                            envelope.evidence.source.as_ref(),
                            Some(&at(expected.parameters))
                        );
                        assert!(signatures.insert(envelope.id));
                        own_signatures += 1;
                    }
                }
                assert_eq!(
                    own_signatures, 1,
                    "one source-exact own Function parameter signature"
                );
                owner_references.extend([written, full]);
                owner_frames.push((case_index, function_index, symbol));
            }
        }
        assert_eq!(modules.len(), 3);
        assert_eq!(functions.len(), 3);
        assert_eq!(function_definitions.len(), 3);
        assert_eq!(function_relations.len(), 3);
        assert_eq!(signatures.len(), 3);
        assert_eq!(calls.len(), 2);
        assert_eq!(owner_references.len(), 6);
        let owner_read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                owner_references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(owner_read.data.execution.is_complete());
        assert_eq!(owner_read.data.chunks.len(), 6);
        for (chunk, reference) in owner_read.data.chunks.iter().zip(&owner_references) {
            assert_eq!(&chunk.reference, reference);
            let file = doc
                .files
                .iter()
                .find(|file| file.id == reference.span().file())
                .unwrap();
            let case = cases.iter().find(|case| case.path == file.path).unwrap();
            assert_eq!(
                chunk.bytes,
                case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        // All three current Functions and their own Definitions precede the missing-Field probe.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(case_index, function_index, parent) in &owner_frames {
            let case = &cases[case_index];
            let expected = &case.functions[function_index];
            let file = doc
                .files
                .iter()
                .find(|file| file.path == case.path)
                .unwrap();
            let at = |range: ByteRange| {
                SourceRef::new(
                    receipt.repository,
                    receipt.generation,
                    SourceSpan::new(file.id, range.0, range.1).unwrap(),
                    file.content_hash,
                    None,
                )
            };
            for &(name, full_span, name_span) in expected.properties {
                assert!(expected.object.0 <= full_span.0 && full_span.1 <= expected.object.1);
                let full = at(full_span);
                let written = at(name_span);
                assert_eq!(
                    &case.raw[usize::try_from(name_span.0).unwrap()
                        ..usize::try_from(name_span.1).unwrap()],
                    name.as_bytes()
                );
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "one exact written Field Definition for {name} in {}",
                    case.path
                );
                let site = sites[0];
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(site.evidence.source.as_ref(), Some(&full));
                assert_eq!(site.enclosing, Some(parent));
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("the written Field Definition resolves to its actual Entity")
                };
                let selected = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                let entity = selected[0];
                assert_eq!(entity.kind, EntityKind::Field);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                assert!(!functions.contains(&symbol));
                assert!(fields.insert(symbol));
                assert!(definitions.insert(site.id));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    edges.len(),
                    1,
                    "native Contains keeps exact Field/{name} source"
                );
                assert!(relations.insert(edges[0].id));
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(explain.data.entity.id, symbol);
                assert_eq!(explain.data.entity.kind, EntityKind::Field);
                assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
                assert_eq!(
                    explain.data.entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent))
                );
                let selected = explain
                    .data
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition)
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, site.id);
                assert_eq!(selected[0].source, written);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                assert_eq!(selected[0].enclosing, Some(parent));
                assert_eq!(selected[0].target, OccurrenceTarget::Resolved { symbol });
                let selected = explain
                    .data
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].id, edges[0].id);
                assert_eq!(selected[0].evidence.source.as_ref(), Some(&full));
                references.extend([written, full]);
            }
        }
        assert_eq!(fields.len(), 3);
        assert_eq!(definitions.len(), 3);
        assert_eq!(relations.len(), 3);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 6);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            let file = doc
                .files
                .iter()
                .find(|file| file.id == reference.span().file())
                .unwrap();
            let case = cases.iter().find(|case| case.path == file.path).unwrap();
            assert_eq!(
                chunk.bytes,
                case.raw[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        (
            modules,
            functions,
            function_definitions,
            function_relations,
            signatures,
            fields,
            definitions,
            relations,
            imports,
            calls,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    for case in cases {
        let path = source.path().join(case.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, case.raw).unwrap();
    }
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_interface_field_union_properties_keep_actual_duration_owner_in_durable_service() {
    type ByteRange = (u64, u64);
    type WrittenDeclaration = (&'static str, ByteRange, ByteRange);
    type WrittenProperty = (usize, WrittenDeclaration);
    const PATH: &str = "types/built-in-components.d.ts";
    const RAW: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_interface_field_union_properties/types/built-in-components.d.ts"
    );
    let outer_properties: &[WrittenDeclaration] = &[("duration", (271, 373), (271, 279))];
    let properties: &[WrittenProperty] = &[
        (0, ("enter", (328, 341), (328, 333))),
        (0, ("leave", (351, 364), (351, 356))),
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        assert_eq!(
            RAW.len(),
            1764,
            "the complete unchanged original is required"
        );
        assert_eq!(RAW.windows(2).filter(|pair| *pair == b"\r\n").count(), 63);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(doc.files.len(), 1);
        assert_eq!(&RAW[279..280], b"?");
        assert_eq!(&RAW[280..281], b":");
        assert_eq!(&RAW[287..288], b"|");
        assert_eq!(&RAW[289..295], b"number");
        assert_eq!(&RAW[303..309], b"string");
        assert!(RAW[317..373].starts_with(b"{") && RAW[317..373].ends_with(b"}"));
        let records = doc
            .files
            .iter()
            .filter(|file| file.path == PATH)
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 1);
        let file = records[0];
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, 1764);
        assert_eq!(file.content_hash, content_hash(RAW));
        let at = |range: (u64, u64)| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, range.0, range.1).unwrap(),
                file.content_hash,
                None,
            )
        };
        let whole = at((0, 1764));
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, RAW);
        let modules = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module && entity.evidence.source.as_ref() == Some(&whole)
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1, "whole-original Module");
        let module = modules[0];
        assert_eq!(module.canonical_name, PATH);
        assert_eq!(
            module.container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        let binding = |name: &str, kind, full_span, name_span, parent, label: Option<&str>| {
            let full = at(full_span);
            let written = at(name_span);
            assert_eq!(
                &RAW[usize::try_from(name_span.0).unwrap()..usize::try_from(name_span.1).unwrap()],
                name.as_bytes(),
            );
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(
                sites.len(),
                1,
                "one exact written {kind:?} Definition for {name} in {PATH}"
            );
            let site = sites[0];
            if let Some(label) = label {
                assert_eq!(site.syntax_kind, label);
            }
            assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(site.evidence.source.as_ref(), Some(&full));
            assert_eq!(site.enclosing, Some(parent));
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("a written {kind:?} Definition resolves to its own Entity")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            let entity = entities[0];
            assert_eq!(entity.kind, kind);
            assert_eq!(entity.language, "typescript");
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.evidence.source.as_ref(), Some(&full));
            assert_eq!(
                entity.container,
                Some(rootlight_ir::ContainerRef::Entity(parent))
            );
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&full)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                edges.len(),
                1,
                "native Contains keeps exact {kind:?}/{name} source"
            );
            (symbol, site.id, edges[0].id)
        };
        let interface = binding(
            "TransitionProps",
            EntityKind::Interface,
            (105, 1256),
            (115, 130),
            module.id,
            Some("typescript.type_identifier.definition"),
        )
        .0;
        let mut outer_ids = Vec::new();
        let mut outer_fields = std::collections::BTreeSet::new();
        for &(name, full_span, name_span) in outer_properties {
            let outer = binding(
                name,
                EntityKind::Field,
                full_span,
                name_span,
                interface,
                Some("typescript.property_identifier.definition"),
            )
            .0;
            assert!(outer_fields.insert(outer));
            assert_ne!(outer, interface);
            outer_ids.push(outer);
        }
        assert_eq!(outer_fields.len(), 1);
        for envelope in logical_lexical_envelopes(doc) {
            let lexical = rootlight_ir::decode_lexical_evidence_envelope(&envelope).unwrap();
            assert!(
                lexical.kind() != rootlight_ir::LexicalEvidenceKind::Signature
                    || lexical.subject() != rootlight_ir::FactRef::Entity(outer_ids[0]),
                "duration remains a typed Field, not a callable Signature owner"
            );
        }
        let legacy_alias = binding(
            "TransitionGroupProps",
            EntityKind::TypeAlias,
            (1336, 1438),
            (1341, 1361),
            module.id,
            Some("typescript.type_identifier.definition"),
        )
        .0;
        assert_ne!(legacy_alias, interface);
        assert!(!outer_fields.contains(&legacy_alias));
        let mut legacy_fields = std::collections::BTreeSet::new();
        let mut legacy_definitions = std::collections::BTreeSet::new();
        let mut legacy_relations = std::collections::BTreeSet::new();
        for (name, full, written) in [
            ("tag", (1401, 1413), (1401, 1404)),
            ("moveClass", (1417, 1435), (1417, 1426)),
        ] {
            let (symbol, definition, relation) = binding(
                name,
                EntityKind::Field,
                full,
                written,
                legacy_alias,
                Some("typescript.type_alias.property_identifier.definition"),
            );
            assert!(legacy_fields.insert(symbol));
            assert!(legacy_definitions.insert(definition));
            assert!(legacy_relations.insert(relation));
            assert_ne!(symbol, interface);
            assert!(!outer_fields.contains(&symbol));
        }
        assert_eq!(legacy_fields.len(), 2);
        let owner_references = vec![
            at((115, 130)),
            at((105, 1256)),
            at((271, 279)),
            at((271, 373)),
        ];
        let owner_read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                owner_references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(owner_read.data.execution.is_complete());
        assert_eq!(owner_read.data.chunks.len(), 4);
        for (chunk, reference) in owner_read.data.chunks.iter().zip(&owner_references) {
            assert_eq!(&chunk.reference, reference);
            assert_eq!(
                chunk.bytes,
                RAW[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        // The actual Interface and duration Field, their own Definitions and raw reads precede enter.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut references = Vec::new();
        for &(owner_index, (name, full_span, name_span)) in properties {
            let outer = outer_ids[owner_index];
            let (symbol, definition, relation) =
                binding(name, EntityKind::Field, full_span, name_span, outer, None);
            assert!(fields.insert(symbol));
            assert!(definitions.insert(definition));
            assert!(relations.insert(relation));
            assert_ne!(symbol, interface);
            assert!(!outer_fields.contains(&symbol));
            assert!(!legacy_fields.contains(&symbol));
            assert_ne!(symbol, legacy_alias);
            assert!(317 <= full_span.0 && full_span.1 <= 373);
            let full = at(full_span);
            let written = at(name_span);
            let explain = service
                .symbol_explain(receipt.generation, symbol, &deadline())
                .unwrap();
            assert!(explain.data.execution.is_complete());
            assert_eq!(explain.data.entity.id, symbol);
            assert_eq!(explain.data.entity.kind, EntityKind::Field);
            assert_eq!(explain.data.entity.evidence.source.as_ref(), Some(&full));
            assert_eq!(
                explain.data.entity.container,
                Some(rootlight_ir::ContainerRef::Entity(outer))
            );
            let sites = explain
                .data
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].id, definition);
            assert_eq!(sites[0].source, written);
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&full));
            assert_eq!(sites[0].target, OccurrenceTarget::Resolved { symbol });
            assert_eq!(sites[0].enclosing, Some(outer));
            let edges = explain
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(outer)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].id, relation);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&full));
            references.extend([written, full]);
        }
        assert_eq!(fields.len(), 2);
        assert_eq!(definitions.len(), 2);
        assert_eq!(relations.len(), 2);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 4);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            let span = reference.span();
            assert_eq!(
                chunk.bytes,
                RAW[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
            );
        }
        (
            module.id,
            interface,
            outer_ids,
            legacy_alias,
            legacy_fields,
            legacy_definitions,
            legacy_relations,
            fields,
            definitions,
            relations,
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, RAW).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_method_parameter_intersection_properties_keep_actual_method_owners_in_durable_service()
 {
    type ByteRange = (u64, u64);
    struct MethodParameterCase {
        method: &'static str,
        method_name: ByteRange,
        method_full: ByteRange,
        formal: ByteRange,
        body: ByteRange,
        parameter_name: ByteRange,
        parameter_full: ByteRange,
        annotation: ByteRange,
        intersection: ByteRange,
        object: ByteRange,
        field_name: ByteRange,
        field_full: ByteRange,
    }
    const PATH: &str = "packages/compiler-sfc/src/babelUtils.ts";
    const RAW: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_parameter_intersection_properties/packages/compiler-sfc/src/babelUtils.ts"
    );
    const CASES: &[MethodParameterCase] = &[
        MethodParameterCase {
            method: "enter",
            method_name: (858, 863),
            method_full: (858, 2241),
            formal: (863, 930),
            body: (931, 2241),
            parameter_name: (864, 868),
            parameter_full: (864, 903),
            annotation: (868, 903),
            intersection: (870, 903),
            object: (877, 903),
            field_name: (879, 887),
            field_full: (879, 901),
        },
        MethodParameterCase {
            method: "leave",
            method_name: (2248, 2253),
            method_full: (2248, 2584),
            formal: (2253, 2320),
            body: (2321, 2584),
            parameter_name: (2254, 2258),
            parameter_full: (2254, 2293),
            annotation: (2258, 2293),
            intersection: (2260, 2293),
            object: (2267, 2293),
            field_name: (2269, 2277),
            field_full: (2269, 2291),
        },
    ];
    let assert_generation = |service: &FirstSliceService, receipt: &FirstSliceIndexReceipt| {
        assert_eq!(
            RAW.len(),
            11162,
            "the complete unchanged original is required"
        );
        assert_eq!(RAW.windows(2).filter(|pair| *pair == b"\r\n").count(), 423);
        let slice = |range: ByteRange| {
            &RAW[usize::try_from(range.0).unwrap()..usize::try_from(range.1).unwrap()]
        };
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        assert_eq!(doc.files.len(), 1);
        let records = doc
            .files
            .iter()
            .filter(|file| file.path == PATH)
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 1);
        let file = records[0];
        assert_eq!(file.language, "typescript");
        assert_eq!(file.byte_length, 11162);
        assert_eq!(file.content_hash, content_hash(RAW));
        let at = |range: ByteRange| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, range.0, range.1).unwrap(),
                file.content_hash,
                None,
            )
        };
        let whole = at((0, 11162));
        assert_eq!(file.evidence.source.as_ref(), Some(&whole));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![whole.clone()],
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].reference, whole);
        assert_eq!(read.data.chunks[0].bytes, RAW);
        let modules = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module && entity.evidence.source.as_ref() == Some(&whole)
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1, "one whole-source Module");
        let module = modules[0];
        assert_eq!(module.canonical_name, PATH);
        assert_eq!(
            module.container,
            Some(rootlight_ir::ContainerRef::File(file.id))
        );
        let binding =
            |name: &str, kind, name_span, entity_span, evidence_span, label: Option<&str>| {
                assert_eq!(slice(name_span), name.as_bytes());
                let written = at(name_span);
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    definitions.len(),
                    1,
                    "actual {kind:?} own Definition {name} at {name_span:?}"
                );
                let definition = definitions[0];
                if let Some(label) = label {
                    assert_eq!(definition.syntax_kind, label);
                }
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                assert_eq!(
                    definition.evidence.source.as_ref(),
                    Some(&at(evidence_span))
                );
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("the written {kind:?} {name} resolves to its own actual Entity")
                };
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                let entity = entities[0];
                assert_eq!(
                    entity.kind, kind,
                    "actual materialized carrier kind for {name}"
                );
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.language, "typescript");
                assert_eq!(entity.repository, receipt.repository);
                assert_eq!(entity.generation, receipt.generation);
                assert_eq!(entity.evidence.source.as_ref(), Some(&at(entity_span)));
                (symbol, definition.id)
            };
        let owned = |symbol, definition, parent, evidence_span| {
            let entity = doc
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            let definition = doc
                .occurrences
                .iter()
                .find(|site| site.id == definition)
                .unwrap();
            assert_eq!(
                entity.container,
                Some(rootlight_ir::ContainerRef::Entity(parent))
            );
            assert_eq!(definition.enclosing, Some(parent));
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1, "one direct actual Contains");
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&at(evidence_span)));
            edges[0].id
        };
        let rooted_callable = |callable, parameter_full: ByteRange| {
            let mut seen = std::collections::BTreeSet::new();
            let mut current = callable;
            loop {
                assert!(seen.insert(current), "actual callable ancestry is acyclic");
                assert!(seen.len() <= doc.entities.len());
                let entities = doc
                    .entities
                    .iter()
                    .filter(|entity| entity.id == current)
                    .collect::<Vec<_>>();
                assert_eq!(entities.len(), 1);
                let entity = entities[0];
                let source = entity.evidence.source.as_ref().unwrap();
                assert_eq!(source.repository(), receipt.repository);
                assert_eq!(source.generation(), receipt.generation);
                assert_eq!(source.span().file(), file.id);
                assert_eq!(source.content_hash(), file.content_hash);
                assert!(source.span().start_byte() <= parameter_full.0);
                assert!(parameter_full.1 <= source.span().end_byte());
                if current == module.id {
                    assert_eq!(
                        entity.container,
                        Some(rootlight_ir::ContainerRef::File(file.id))
                    );
                    break;
                }
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                    panic!("the actual named callable reaches its own source Module")
                };
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(current)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1, "actual rooted callable Contains chain");
                assert_eq!(edges[0].evidence.source.as_ref(), Some(source));
                current = parent;
            }
        };
        let formal_signature = |symbol, formal: ByteRange| {
            let mut own = std::collections::BTreeSet::new();
            for envelope in logical_lexical_envelopes(doc) {
                let signature = rootlight_ir::decode_lexical_evidence_envelope(&envelope).unwrap();
                if signature.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                    && signature.subject() == rootlight_ir::FactRef::Entity(symbol)
                {
                    assert!(!signature.is_truncated());
                    assert_eq!(
                        signature.text(),
                        std::str::from_utf8(slice(formal)).unwrap()
                    );
                    assert_eq!(signature.complete_text_hash(), content_hash(slice(formal)));
                    assert_eq!(envelope.repository, receipt.repository);
                    assert_eq!(envelope.generation, receipt.generation);
                    assert_eq!(envelope.evidence.source.as_ref(), Some(&at(formal)));
                    assert!(own.insert(envelope.id));
                }
            }
            assert_eq!(
                own.len(),
                1,
                "one authentic own formal Signature at {formal:?}"
            );
            *own.iter().next().unwrap()
        };
        let imports = doc
            .occurrences
            .iter()
            .filter(|site| site.file == file.id && site.role == OccurrenceRole::ImportUse)
            .collect::<Vec<_>>();
        assert!(
            !imports.is_empty(),
            "whole-source imports remain observable"
        );
        let mut import_ids = std::collections::BTreeSet::new();
        for site in imports {
            assert_eq!(site.source.repository(), receipt.repository);
            assert_eq!(site.source.generation(), receipt.generation);
            assert_eq!(site.source.content_hash(), file.content_hash);
            assert_eq!(site.source.span().file(), file.id);
            assert!(site.source.span().start_byte() < site.source.span().end_byte());
            assert!(site.source.span().end_byte() <= 11162);
            assert!(import_ids.insert(site.id));
        }
        let mut method_ids = std::collections::BTreeSet::new();
        let mut method_definitions = std::collections::BTreeSet::new();
        let mut method_contains = std::collections::BTreeSet::new();
        let mut parameter_ids = std::collections::BTreeSet::new();
        let mut parameter_definitions = std::collections::BTreeSet::new();
        let mut parameter_contains = std::collections::BTreeSet::new();
        let mut signatures = std::collections::BTreeSet::new();
        let mut owner_frames = Vec::new();
        let mut owner_references = Vec::new();
        for case in CASES {
            assert_eq!(slice(case.method_name), case.method.as_bytes());
            assert_eq!(case.method_name.0, case.method_full.0);
            assert_eq!(case.method_name.1, case.formal.0);
            assert!(case.formal.0 < case.parameter_full.0 && case.parameter_full.1 < case.formal.1);
            assert!(case.formal.1 < case.body.0);
            assert_eq!(case.body.1, case.method_full.1);
            assert!(slice(case.body).starts_with(b"{") && slice(case.body).ends_with(b"}"));
            assert_eq!(slice(case.parameter_name), b"node");
            assert_eq!(
                slice(case.parameter_full),
                b"node: Node & { scopeIds?: Set<string> }"
            );
            assert_eq!(case.parameter_name.0, case.parameter_full.0);
            assert_eq!(case.parameter_name.1, case.annotation.0);
            assert_eq!(case.parameter_full.1, case.annotation.1);
            assert_eq!(case.annotation.1, case.intersection.1);
            assert_eq!(slice(case.annotation).first(), Some(&b':'));
            assert!(slice(case.intersection).contains(&b'&'));
            assert!(case.intersection.0 < case.object.0 && case.object.1 <= case.intersection.1);
            assert!(slice(case.object).starts_with(b"{") && slice(case.object).ends_with(b"}"));
            assert_eq!(
                slice(case.formal),
                b"(node: Node & { scopeIds?: Set<string> }, parent: Node | undefined)"
            );
            // Parameters retain NAME evidence; FULL annotations remain separate source geometry.
            let (parameter, definition) = binding(
                "node",
                EntityKind::Parameter,
                case.parameter_name,
                case.parameter_name,
                case.parameter_name,
                Some("typescript.identifier.definition"),
            );
            let (method, method_definition) = binding(
                case.method,
                EntityKind::Method,
                case.method_name,
                case.method_full,
                case.method_full,
                Some("typescript.property_identifier.definition"),
            );
            assert!(
                parameter_ids.insert(parameter),
                "same-name Parameters have distinct current identities"
            );
            assert!(parameter_definitions.insert(definition));
            assert!(method_ids.insert(method));
            assert!(method_definitions.insert(method_definition));
            assert!(parameter_contains.insert(owned(
                parameter,
                definition,
                method,
                case.parameter_name
            )));
            let entity = doc
                .entities
                .iter()
                .find(|entity| entity.id == method)
                .unwrap();
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                panic!("the actual named Method has its own materialized parent")
            };
            assert_ne!(parent, method);
            assert!(method_contains.insert(owned(
                method,
                method_definition,
                parent,
                case.method_full
            )));
            rooted_callable(method, case.parameter_full);
            assert!(signatures.insert(formal_signature(method, case.formal)));
            owner_references.extend([
                at(case.parameter_name),
                at(case.parameter_full),
                at(case.method_name),
                at(case.method_full),
            ]);
            owner_frames.push(parameter);
        }
        assert_eq!(method_ids.len(), 2);
        assert_eq!(parameter_ids.len(), 2);
        assert!(method_ids.is_disjoint(&parameter_ids));
        // This already-qualified neighbor keeps its own actual Function and Parameter.
        let (healthy_function, healthy_function_definition) = binding(
            "markScopeIdentifier",
            EntityKind::Function,
            (5601, 5620),
            (5592, 5976),
            (5592, 5976),
            Some("typescript.identifier.definition"),
        );
        let healthy_function_contains = owned(
            healthy_function,
            healthy_function_definition,
            module.id,
            (5592, 5976),
        );
        rooted_callable(healthy_function, (5625, 5664));
        assert!(signatures.insert(formal_signature(healthy_function, (5620, 5726))));
        let (healthy_parameter, healthy_parameter_definition) = binding(
            "node",
            EntityKind::Parameter,
            (5625, 5629),
            (5625, 5629),
            (5625, 5629),
            Some("typescript.identifier.definition"),
        );
        let healthy_parameter_contains = owned(
            healthy_parameter,
            healthy_parameter_definition,
            healthy_function,
            (5625, 5629),
        );
        let (healthy_field, healthy_field_definition) = binding(
            "scopeIds",
            EntityKind::Field,
            (5640, 5648),
            (5640, 5662),
            (5640, 5662),
            Some("typescript.parameter_field.property_identifier.definition"),
        );
        let healthy_field_contains = owned(
            healthy_field,
            healthy_field_definition,
            healthy_parameter,
            (5640, 5662),
        );
        assert!(!parameter_ids.contains(&healthy_parameter));
        assert!(!method_ids.contains(&healthy_function));
        owner_references.extend([
            at((5601, 5620)),
            at((5592, 5976)),
            at((5625, 5629)),
            at((5625, 5664)),
            at((5640, 5648)),
            at((5640, 5662)),
        ]);
        assert_eq!(signatures.len(), 3);
        assert_eq!(owner_references.len(), 14);
        let owner_reads = service
            .source_read_with_options_and_budget(
                receipt.generation,
                owner_references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(owner_reads.data.execution.is_complete());
        assert_eq!(owner_reads.data.chunks.len(), owner_references.len());
        for (chunk, reference) in owner_reads.data.chunks.iter().zip(&owner_references) {
            assert_eq!(&chunk.reference, reference);
            assert_eq!(
                chunk.bytes,
                slice((reference.span().start_byte(), reference.span().end_byte()))
            );
        }
        // Both actual Method/Parameter carriers and the healthy neighbor precede either target Field.
        let mut fields = std::collections::BTreeSet::new();
        let mut definitions = std::collections::BTreeSet::new();
        let mut relations = std::collections::BTreeSet::new();
        let mut field_references = Vec::new();
        for (case, parameter) in CASES.iter().zip(&owner_frames) {
            assert!(case.object.0 < case.field_full.0 && case.field_full.1 < case.object.1);
            assert_eq!(slice(case.field_name), b"scopeIds");
            assert_eq!(slice(case.field_full), b"scopeIds?: Set<string>");
            let (field, definition) = binding(
                "scopeIds",
                EntityKind::Field,
                case.field_name,
                case.field_full,
                case.field_full,
                None,
            );
            assert_ne!(field, healthy_field);
            assert!(!parameter_ids.contains(&field) && !method_ids.contains(&field));
            assert!(fields.insert(field));
            assert!(definitions.insert(definition));
            let relation = owned(field, definition, *parameter, case.field_full);
            assert!(relations.insert(relation));
            let explain = service
                .symbol_explain(receipt.generation, field, &deadline())
                .unwrap();
            assert!(explain.data.execution.is_complete());
            assert_eq!(explain.data.entity.id, field);
            assert_eq!(explain.data.entity.kind, EntityKind::Field);
            assert_eq!(
                explain.data.entity.evidence.source.as_ref(),
                Some(&at(case.field_full))
            );
            assert_eq!(
                explain.data.entity.container,
                Some(rootlight_ir::ContainerRef::Entity(*parameter))
            );
            let own = explain
                .data
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .collect::<Vec<_>>();
            assert_eq!(own.len(), 1);
            assert_eq!(own[0].id, definition);
            assert_eq!(own[0].source, at(case.field_name));
            assert_eq!(own[0].evidence.source.as_ref(), Some(&at(case.field_full)));
            assert_eq!(own[0].target, OccurrenceTarget::Resolved { symbol: field });
            assert_eq!(own[0].enclosing, Some(*parameter));
            let contains = explain
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(*parameter)
                        && edge.object == RelationEndpoint::Entity(field)
                })
                .collect::<Vec<_>>();
            assert_eq!(contains.len(), 1);
            assert_eq!(contains[0].id, relation);
            assert_eq!(
                contains[0].evidence.source.as_ref(),
                Some(&at(case.field_full))
            );
            field_references.extend([at(case.field_name), at(case.field_full)]);
        }
        assert_eq!(fields.len(), 2);
        assert_eq!(definitions.len(), 2);
        assert_eq!(relations.len(), 2);
        assert_eq!(field_references.len(), 4);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                field_references.clone(),
                SourceReadOptions::new()
                    .with_encoding(SourceEncoding::Bytes)
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 4);
        for (chunk, reference) in read.data.chunks.iter().zip(&field_references) {
            assert_eq!(&chunk.reference, reference);
            assert_eq!(
                chunk.bytes,
                slice((reference.span().start_byte(), reference.span().end_byte()))
            );
        }
        (
            module.id,
            (method_ids, method_definitions, method_contains),
            (parameter_ids, parameter_definitions, parameter_contains),
            signatures,
            import_ids,
            (
                (
                    healthy_function,
                    healthy_function_definition,
                    healthy_function_contains,
                ),
                (
                    healthy_parameter,
                    healthy_parameter_definition,
                    healthy_parameter_contains,
                ),
                (
                    healthy_field,
                    healthy_field_definition,
                    healthy_field_contains,
                ),
            ),
            (fields, definitions, relations),
        )
    };
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, RAW).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository_with_mode(
            source.path(),
            FirstSliceIndexMode::Structural,
            &cancellation,
        )
        .unwrap();
    let identities = assert_generation(&service, &first);
    for reopen in [false, true] {
        if reopen {
            drop(service);
            service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        }
        let prepared = service
            .prepare_repository_with_mode_and_progress(
                source.path(),
                FirstSliceIndexMode::Structural,
                &cancellation,
                |_| {},
            )
            .unwrap();
        let commit = service
            .publish_prepared_with_metrics(prepared, &cancellation)
            .unwrap();
        assert_eq!(commit.receipt(), &first);
        let work = commit.evidence();
        assert_eq!(
            work.strategy,
            FirstSliceIndexOperationStrategy::RetainedGeneration
        );
        assert_eq!(work.fallback_reason, None);
        assert_eq!(work.invalidated_units, 0);
        assert_eq!(work.changed_inputs, 0);
        assert_eq!(work.changed_files, 0);
        assert_eq!(work.rebuilt_files, 0);
        assert_eq!(work.rebuilt_facts, 0);
        assert!(work.planned_fact_work.is_empty());
        assert!(work.normalized_fact_work.is_empty());
        assert_eq!(assert_generation(&service, &first), identities);
    }
}

#[test]
fn typescript_branch_callback_parameters_keep_identity_in_durable_service() {
    use rootlight_ir::{ContainerRef, RelationEndpoint, derive_relation_record_id};
    use std::collections::BTreeSet;

    const PATH: &str = "packages/server-renderer/src/render-context.ts";
    const RAW: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_union_type_properties/packages/server-renderer/src/render-context.ts"
    );
    assert_eq!(RAW.len(), 3982);
    assert_eq!(
        RAW.windows(2).filter(|bytes| *bytes == b"\r\n").count(),
        134
    );
    let assert_generation = |service: &FirstSliceService,
                             receipt: &FirstSliceIndexReceipt,
                             raw: &[u8]|
     -> (SymbolId, [SymbolId; 4]) {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == PATH)
            .unwrap();
        assert_eq!(file.byte_length, u64::try_from(raw.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(raw));
        let at = |start, end| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(file.id, start, end).unwrap(),
                content_hash(raw),
                None,
            )
        };
        let text = std::str::from_utf8(raw).unwrap();
        let functions: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .collect();
        let direct_callee = "(() => {})";
        let invocation = text.find("(() => {})()");
        assert_eq!(
            functions.len(),
            1 + usize::from(invocation.is_some()),
            "only the named function and its directly invoked arrow have Function entities"
        );
        let owner = functions
            .iter()
            .copied()
            .find(|entity| entity.canonical_name == "normalizeAsync")
            .unwrap();
        if let Some(start) = invocation {
            let start = u64::try_from(start).unwrap();
            let end = start + u64::try_from(direct_callee.len()).unwrap();
            let callable = functions
                .iter()
                .copied()
                .find(|entity| entity.canonical_name == "<anonymous>")
                .unwrap();
            assert_eq!(
                callable.evidence.source.as_ref(),
                Some(&at(start + 1, end - 1))
            );
            let source = at(start, end);
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::CallSite && site.source == source)
                .collect();
            let [site] = sites.as_slice() else {
                panic!("the injected direct callee has one CallSite")
            };
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: callable.id
                }
            );
            let calls: Vec<_> = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.subject == RelationEndpoint::Occurrence(site.id)
                })
                .collect();
            let [call] = calls.as_slice() else {
                panic!("the direct callee owns one Calls edge")
            };
            assert_eq!(call.object, RelationEndpoint::Entity(callable.id));
            assert_eq!(call.evidence.source.as_ref(), Some(&source));
        }
        assert_eq!(owner.canonical_name, "normalizeAsync");
        assert_eq!(owner.language, "typescript");
        let owner_source = owner.evidence.source.as_ref().unwrap();
        assert_eq!(owner_source.repository(), receipt.repository);
        assert_eq!(owner_source.generation(), receipt.generation);
        assert_eq!(owner_source.content_hash(), content_hash(raw));
        assert_eq!(owner_source.span().file(), file.id);
        let Some(ContainerRef::Entity(module_id)) = owner.container else {
            panic!("the named Function retains its actual Module container")
        };
        let module = document
            .entities
            .iter()
            .find(|entity| entity.id == module_id)
            .unwrap();
        assert_eq!(module.kind, EntityKind::Module);
        assert_eq!(module.container, Some(ContainerRef::File(file.id)));
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(module_id)
                && edge.object == RelationEndpoint::Entity(owner.id)
                && edge.evidence.source.as_ref() == Some(owner_source)
        }));
        let branches: Vec<_> = text
            .match_indices("return (key, cb)")
            .map(|(start, _)| start)
            .collect();
        assert_eq!(branches.len(), 2);
        let mut parameters = Vec::new();
        let mut definitions = BTreeSet::new();
        let mut contains = BTreeSet::new();
        let mut references = vec![at(0, u64::try_from(raw.len()).unwrap())];
        for branch in branches {
            for (name, offset) in [("key", 8), ("cb", 13)] {
                let start = u64::try_from(branch + offset).unwrap();
                let end = start + u64::try_from(name.len()).unwrap();
                let source = at(start, end);
                assert!(
                    owner_source.span().start_byte() <= start
                        && end <= owner_source.span().end_byte()
                );
                assert_eq!(
                    &raw[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()],
                    name.as_bytes()
                );
                let own: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition && site.source == source)
                    .collect();
                assert_eq!(
                    own.len(),
                    1,
                    "actual branch Parameter Definition {name}@{start}"
                );
                let definition = own[0];
                assert_eq!(definition.syntax_kind, "typescript.identifier.definition");
                assert_eq!(definition.enclosing, Some(owner.id));
                assert_eq!(definition.evidence.source.as_ref(), Some(&source));
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("the branch Parameter owns a resolved Definition")
                };
                let entities: Vec<_> = document
                    .entities
                    .iter()
                    .filter(|entity| entity.id == symbol)
                    .collect();
                assert_eq!(entities.len(), 1);
                let parameter = entities[0];
                assert_eq!(parameter.kind, EntityKind::Parameter);
                assert_eq!(parameter.language, "typescript");
                assert_eq!(parameter.canonical_name, name);
                assert_eq!(parameter.repository, receipt.repository);
                assert_eq!(parameter.generation, receipt.generation);
                assert_eq!(parameter.container, Some(ContainerRef::Entity(owner.id)));
                assert_eq!(parameter.evidence.source.as_ref(), Some(&source));
                let edges: Vec<_> = document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(owner.id)
                            && edge.object == RelationEndpoint::Entity(symbol)
                    })
                    .collect();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].evidence.source.as_ref(), Some(&source));
                assert!(edges[0].evidence.derivation.is_empty());
                assert_eq!(edges[0].id, derive_relation_record_id(edges[0]).unwrap());
                assert!(definitions.insert(definition.id));
                assert!(contains.insert(edges[0].id));
                parameters.push(symbol);
                references.push(source);
            }
        }
        assert_eq!(parameters.iter().copied().collect::<BTreeSet<_>>().len(), 4);
        assert_eq!(definitions.len(), 4);
        assert_eq!(contains.len(), 4);
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Parameter
                        && entity.container == Some(ContainerRef::Entity(owner.id))
                        && matches!(entity.canonical_name.as_str(), "key" | "cb")
                })
                .count(),
            4
        );
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                references.clone(),
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0)
                    .with_encoding(SourceEncoding::Bytes),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), 5);
        for (chunk, reference) in read.data.chunks.iter().zip(&references) {
            assert_eq!(&chunk.reference, reference);
            assert_eq!(
                chunk.bytes,
                raw[usize::try_from(reference.span().start_byte()).unwrap()
                    ..usize::try_from(reference.span().end_byte()).unwrap()]
            );
        }
        (owner.id, parameters.try_into().unwrap())
    };
    let source = durable_test_tempdir();
    let path = source.path().join(PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, RAW).unwrap();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    // Preserve edited generations for exact historical source reads after reopen.
    let policy = FirstSliceStoragePolicy::resolve_user_config(
        Some("version = \"1.3\"\n[storage]\nretained_generations = 6\n"),
        6,
    )
    .unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let identities = assert_generation(&service, &first, RAW);
    let prepared = service
        .prepare_repository_with_mode_and_progress(
            source.path(),
            FirstSliceIndexMode::Structural,
            &deadline(),
            |_| {},
        )
        .unwrap();
    let noop = service
        .publish_prepared_with_metrics(prepared, &deadline())
        .unwrap();
    assert_eq!(noop.receipt(), &first);
    assert_eq!(
        noop.evidence().strategy,
        FirstSliceIndexOperationStrategy::RetainedGeneration
    );
    assert_eq!(noop.evidence().changed_files, 0);
    assert_eq!(noop.evidence().rebuilt_files, 0);
    assert_eq!(assert_generation(&service, noop.receipt(), RAW), identities);
    let text = std::str::from_utf8(RAW).unwrap();
    let header = "function normalizeAsync(cache, method) {\r\n";
    assert_eq!(text.matches(header).count(), 1);
    let commented = text.replacen(
        header,
        &format!("{header}  // callback identity is independent of body comments\r\n"),
        1,
    );
    fs::write(&path, commented.as_bytes()).unwrap();
    let edited = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(
        assert_generation(&service, &edited, commented.as_bytes()),
        identities
    );
    let anchor = "  const fn = cache[method]\r\n";
    assert_eq!(commented.matches(anchor).count(), 1);
    let empty_scopes = commented.replacen(
        anchor,
        &format!("  ;(() => {{}})()\r\n  {{}}\r\n{anchor}"),
        1,
    );
    fs::write(&path, empty_scopes.as_bytes()).unwrap();
    let inserted = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_ne!(inserted.generation, edited.generation);
    assert_eq!(
        assert_generation(&service, &inserted, empty_scopes.as_bytes()),
        identities
    );
    fs::write(&path, RAW).unwrap();
    let restored = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_ne!(restored.generation, inserted.generation);
    assert_eq!(assert_generation(&service, &restored, RAW), identities);
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    for (receipt, raw) in [
        (&first, RAW),
        (&edited, commented.as_bytes()),
        (&inserted, empty_scopes.as_bytes()),
        (&restored, RAW),
    ] {
        assert_eq!(assert_generation(&reopened, receipt, raw), identities);
    }
    let noop = reopened
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(noop.generation, restored.generation);
    assert_eq!(assert_generation(&reopened, &noop, RAW), identities);
}

#[test]
fn typescript_written_declaration_roles_survive_edits_and_durable_reopen() {
    use rootlight_ir::{ContainerRef, RelationEndpoint};
    use std::collections::BTreeSet;

    const REF_PATH: &str = "src/v3/reactivity/ref.ts";
    const CLASS_PATH: &str = "types/test/vue-test.ts";
    const REF_RAW: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_type_return_properties/src/v3/reactivity/ref.ts"
    );
    const CLASS_RAW: &[u8] = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_class_properties/types/test/vue-test.ts"
    );
    const HEADERS: [&str; 4] = [
        "export function ref<T extends Ref>(value: T): T",
        "export function ref<T>(value: T): Ref<UnwrapRef<T>>",
        "export function shallowRef<T extends Ref>(value: T): T",
        "export function shallowRef<T>(value: T): ShallowRef<T>",
    ];
    assert_eq!(REF_RAW.len(), 7242);
    assert_eq!(CLASS_RAW.len(), 5871);
    let assert_generation = |service: &FirstSliceService,
                             receipt: &FirstSliceIndexReceipt,
                             ref_raw: &[u8],
                             class_raw: &[u8],
                             ref_headers: &[String; 4]|
     -> Vec<SymbolId> {
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let mut ids = Vec::new();
        let mut bodyless = BTreeSet::new();
        for (path, raw) in [(REF_PATH, ref_raw), (CLASS_PATH, class_raw)] {
            let file = document
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap();
            assert_eq!(file.content_hash, content_hash(raw));
            assert_eq!(file.byte_length, u64::try_from(raw.len()).unwrap());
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
                    content_hash(raw),
                    None,
                )
            };
            let text = std::str::from_utf8(raw).unwrap();
            let mut reads = vec![at(0, raw.len())];
            let cases: Vec<(&str, &str, EntityKind)> = if path == REF_PATH {
                ref_headers
                    .iter()
                    .enumerate()
                    .map(|(index, header)| {
                        (
                            header.as_str(),
                            if index < 2 { "ref" } else { "shallowRef" },
                            EntityKind::Function,
                        )
                    })
                    .collect()
            } else {
                vec![
                    ("  testMethods() {", "testMethods", EntityKind::Method),
                    (
                        "  static testMethods() {",
                        "testMethods",
                        EntityKind::Method,
                    ),
                ]
            };
            for (header, name, kind) in cases {
                assert_eq!(text.matches(header).count(), 1);
                let start = text.find(header).unwrap();
                let name_start = start + header.find(name).unwrap();
                let name_ref = at(name_start, name_start + name.len());
                let definitions: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == name_ref
                    })
                    .collect();
                assert_eq!(definitions.len(), 1, "own written declaration: {header}");
                let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
                    panic!("the declaration owns its exact written NAME")
                };
                let entity = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.language, "typescript");
                let full = entity.evidence.source.as_ref().unwrap();
                assert_eq!(full.repository(), receipt.repository);
                assert_eq!(full.generation(), receipt.generation);
                assert_eq!(full.content_hash(), content_hash(raw));
                assert_eq!(full.span().file(), file.id);
                assert!(full.span().start_byte() <= name_ref.span().start_byte());
                assert!(full.span().end_byte() >= name_ref.span().end_byte());
                let Some(ContainerRef::Entity(parent)) = entity.container else {
                    panic!("a written declaration retains its actual semantic container")
                };
                let parent = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == parent)
                    .unwrap();
                assert_eq!(
                    parent.kind,
                    if path == REF_PATH {
                        EntityKind::Module
                    } else {
                        EntityKind::Class
                    }
                );
                if path == CLASS_PATH {
                    assert_eq!(parent.canonical_name, "Test");
                }
                assert!(document.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent.id)
                        && edge.object == RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(full)
                }));
                let explain = service
                    .symbol_explain(receipt.generation, symbol, &deadline())
                    .unwrap();
                assert!(explain.data.execution.is_complete());
                assert_eq!(&explain.data.entity, entity);
                let formal_start = start + header.find('(').unwrap();
                let formal_end = formal_start + text[formal_start..].find(')').unwrap() + 1;
                let formal = explain
                    .data
                    .signature
                    .as_ref()
                    .expect("own formal Signature");
                assert!(!formal.is_truncated());
                assert_eq!(formal.text(), &text[formal_start..formal_end]);
                assert!(!formal.text().starts_with("export function"));
                reads.extend([name_ref, full.clone(), at(formal_start, formal_end)]);
                ids.push(symbol);
                if path == REF_PATH {
                    assert!(bodyless.insert(symbol));
                    let full_text = &raw[usize::try_from(full.span().start_byte()).unwrap()
                        ..usize::try_from(full.span().end_byte()).unwrap()];
                    assert!(full_text.starts_with(b"function "));
                    assert_eq!(
                        std::str::from_utf8(full_text)
                            .unwrap()
                            .trim()
                            .trim_end_matches(';'),
                        header.strip_prefix("export ").unwrap()
                    );
                    for (child_name, offset, child_kind) in [
                        ("T", header.find('T').unwrap(), EntityKind::TypeParameter),
                        (
                            "value",
                            header.find("value").unwrap(),
                            EntityKind::Parameter,
                        ),
                    ] {
                        let child_ref = at(start + offset, start + offset + child_name.len());
                        let own: Vec<_> = document
                            .occurrences
                            .iter()
                            .filter(|site| {
                                site.role == OccurrenceRole::Definition && site.source == child_ref
                            })
                            .collect();
                        assert_eq!(own.len(), 1);
                        let OccurrenceTarget::Resolved { symbol: child } = own[0].target else {
                            panic!("the overload owns its written generic/value child")
                        };
                        let child = document
                            .entities
                            .iter()
                            .find(|entity| entity.id == child)
                            .unwrap();
                        assert_eq!(child.kind, child_kind);
                        assert_eq!(child.canonical_name, child_name);
                        assert_eq!(child.container, Some(ContainerRef::Entity(symbol)));
                        let child_full = if child_kind == EntityKind::TypeParameter {
                            let before_formals = &header[offset..header.find('(').unwrap()];
                            let generic_end = before_formals.rfind('>').unwrap();
                            let written = before_formals[..generic_end].trim_end();
                            at(start + offset, start + offset + written.len())
                        } else {
                            child_ref.clone()
                        };
                        assert_eq!(child.evidence.source.as_ref(), Some(&child_full));
                        assert!(document.relations.iter().any(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(symbol)
                                && edge.object == RelationEndpoint::Entity(child.id)
                        }));
                        ids.push(child.id);
                        reads.push(child_ref);
                        reads.push(child_full);
                    }
                }
            }
            assert!(!document.skipped_regions.iter().any(|gap| {
                gap.source.span().file() == file.id
                    && gap.detail == "stable-scope-identity-unavailable"
            }));
            let read = service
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
            assert!(read.data.execution.is_complete());
            assert_eq!(read.data.chunks.len(), reads.len());
            for (chunk, reference) in read.data.chunks.iter().zip(&reads) {
                assert_eq!(&chunk.reference, reference);
                assert_eq!(
                    chunk.bytes,
                    raw[usize::try_from(reference.span().start_byte()).unwrap()
                        ..usize::try_from(reference.span().end_byte()).unwrap()]
                );
            }
        }
        assert_eq!(ids.len(), 14);
        assert_eq!(ids.iter().copied().collect::<BTreeSet<_>>().len(), 14);
        assert!(document.relations.iter().all(|edge| {
            edge.predicate != RelationPredicate::Calls
                || !matches!(edge.object, RelationEndpoint::Entity(symbol) if bodyless.contains(&symbol))
        }));
        ids
    };
    let source = durable_test_tempdir();
    for (path, raw) in [(REF_PATH, REF_RAW), (CLASS_PATH, CLASS_RAW)] {
        let path = source.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, raw).unwrap();
    }
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(
        Some("version = \"1.3\"\n[storage]\nretained_generations = 6\n"),
        6,
    )
    .unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let headers = HEADERS.map(str::to_owned);
    let first = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let expected = assert_generation(&service, &first, REF_RAW, CLASS_RAW, &headers);
    let noop = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(noop.generation, first.generation);
    let text = std::str::from_utf8(REF_RAW).unwrap();
    let body_edit = text.replacen("  return createRef(value, false)",
        "  // written overload identities are independent of implementation bodies\r\n  return createRef(value, false)", 1);
    assert_ne!(body_edit, text);
    let pair = format!("{}\r\n{}", HEADERS[0], HEADERS[1]);
    let reversed = format!("{}\r\n{}", HEADERS[1], HEADERS[0]);
    assert_eq!(body_edit.matches(&pair).count(), 1);
    let reordered = body_edit.replacen(&pair, &reversed, 1);
    let formatted_header =
        "export function ref < T /* same written type */ extends Ref > (value : T) : T";
    let formatted = reordered.replacen(HEADERS[0], formatted_header, 1);
    let formatted_headers = [
        formatted_header.to_owned(),
        headers[1].clone(),
        headers[2].clone(),
        headers[3].clone(),
    ];
    let mut generations = vec![(first.clone(), REF_RAW.to_vec(), headers.clone())];
    for (raw, own_headers) in [
        (body_edit.as_bytes(), &headers),
        (reordered.as_bytes(), &headers),
        (formatted.as_bytes(), &formatted_headers),
        (REF_RAW, &headers),
    ] {
        fs::write(source.path().join(REF_PATH), raw).unwrap();
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
            .unwrap();
        assert_eq!(
            assert_generation(&service, &receipt, raw, CLASS_RAW, own_headers),
            expected
        );
        generations.push((receipt, raw.to_vec(), own_headers.clone()));
    }
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    for (receipt, raw, own_headers) in &generations {
        assert_eq!(
            assert_generation(&reopened, receipt, raw, CLASS_RAW, own_headers),
            expected
        );
    }
    let noop = reopened
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(noop.generation, generations.last().unwrap().0.generation);
}
