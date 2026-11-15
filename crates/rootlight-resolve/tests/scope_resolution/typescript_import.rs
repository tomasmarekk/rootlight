//! Native TypeScript module proofs cannot borrow spelling or extension precedence.
//! Fixtures exercise the same source-owned import claim across full and bounded
//! application, including mandatory retraction when another target appears.

use super::*;
use rootlight_ir::{FactDomain, SkippedRegion, SkippedRegionReason, derive_skipped_region_id};

#[path = "typescript_import/compiler.rs"]
pub(super) mod compiler;

fn fixture(module: &str, targets: &[&str]) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.document.files[0].path = "src/core/lifecycle.ts".to_owned();
    fixture.add_entity(
        10,
        "lifecycle.ts",
        fixture.primary_file,
        EntityKind::Module,
        None,
    );
    for (index, path) in targets.iter().enumerate() {
        let identity = u8::try_from(index + 2).unwrap();
        let file = fixture.add_file(identity, path);
        fixture.add_entity(
            u8::try_from(index + 11).unwrap(),
            path,
            file,
            EntityKind::Module,
            None,
        );
    }
    fixture.add_occurrence(
        20,
        "import {value} from './events';",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    for file in &mut fixture.document.files {
        file.language = "typescript".to_owned();
    }
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
        let Some(ContainerRef::File(file)) = entity.container else {
            unreachable!();
        };
        entity.evidence.source = fixture
            .document
            .files
            .iter()
            .find(|row| row.id == file)
            .unwrap()
            .evidence
            .source
            .clone();
    }
    fixture.document.provenance[0].language = "typescript".to_owned();
    let site = &mut fixture.document.occurrences[0];
    site.syntax_kind = "typescript.native_import.import".to_owned();
    site.source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        0,
        30,
    );
    site.evidence.source = Some(site.source.clone());
    site.confidence = Confidence::new(900).unwrap();
    site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
    fixture.document.extensions.push(
        rootlight_ir::new_typescript_module_import_envelope(
            fixture.document.repository,
            fixture.document.generation,
            fixture.provenance,
            site.source.clone(),
            &rootlight_ir::TypeScriptModuleImport {
                literal: SourceSpan::new(fixture.primary_file, 20, 29).unwrap(),
                module: module.to_owned(),
            },
        )
        .unwrap(),
    );
    let mut gap = SkippedRegion {
        id: FactId::from_bytes([0; 20]),
        repository: fixture.document.repository,
        generation: fixture.document.generation,
        source: site.source.clone(),
        domain: FactDomain::Relations,
        reason: SkippedRegionReason::UnsupportedConstruct,
        detail: "unresolved-import-target".to_owned(),
        provenance: fixture.provenance,
        evidence: FactEvidence {
            source: Some(site.source.clone()),
            derivation: Vec::new(),
        },
    };
    gap.id = derive_skipped_region_id(&gap).unwrap();
    fixture.document.skipped_regions.push(gap);
    fixture.validate();
    fixture
}

#[test]
fn relative_module_proofs_select_exact_paths_and_preserve_build_uncertainty() {
    let fixture = fixture("./events", &["src/core/events.ts", "other/events.ts"]);
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let context = ResolverFactContext::new(fixture.content_hash);
    let expected = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap()
        .document;
    for reversed in [false, true] {
        let mut input = fixture.document.clone();
        if reversed {
            input.files.reverse();
            input.entities.reverse();
            input.extensions.reverse();
        }
        let streamed = engine
            .apply_document(input.clone(), context, &cancellation)
            .unwrap();
        let (bounded, estimate) = engine
            .apply_document_bounded(input, context, &cancellation)
            .unwrap();
        assert!(estimate.fits());
        assert_eq!(streamed, expected);
        assert_eq!(bounded, expected);
        let site = &bounded.occurrences[0];
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved {
                symbol: SymbolId::from_bytes([11; 20])
            }
        );
        let imports = bounded
            .relations
            .iter()
            .filter(|row| row.predicate == RelationPredicate::Imports)
            .collect::<Vec<_>>();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].subject, RelationEndpoint::Occurrence(site.id));
        assert_eq!(
            imports[0].object,
            RelationEndpoint::Entity(SymbolId::from_bytes([11; 20]))
        );
        let proof = bounded
            .provenance
            .iter()
            .find(|row| row.id == site.provenance)
            .unwrap();
        assert_eq!(
            proof.rule.as_deref(),
            Some("typescript-relative-module-import-v1.indexed_snapshot")
        );
        assert!(
            proof
                .derivation_parents
                .contains(&FactRef::Fact(fixture.document.extensions[0].id))
        );
        assert!(
            proof
                .derivation_parents
                .contains(&FactRef::File(FileId::from_bytes([2; 20])))
        );
        assert_eq!(
            bounded.skipped_regions[0].detail,
            "typescript-module-import-build-context-unverified"
        );
        assert_eq!(
            bounded.skipped_regions[0].reason,
            SkippedRegionReason::MissingBuildContext
        );
        assert_eq!(
            engine
                .apply_document(bounded.clone(), context, &cancellation)
                .unwrap(),
            bounded
        );
    }
}

#[test]
fn native_imports_decline_missing_external_alias_escape_and_ambiguous_targets() {
    for (module, paths) in [
        ("magic-string", vec!["src/core/magic-string.ts"]),
        ("v3/currentInstance", vec!["src/core/v3/currentInstance.ts"]),
        ("../../../events", vec!["events.ts"]),
        ("./events", vec![]),
        (
            "./events",
            vec!["src/core/events.ts", "src/core/events.tsx"],
        ),
        (
            "./events",
            vec!["src/core/events.ts", "src/core/events.d.ts"],
        ),
        (
            "./events",
            vec!["src/core/events.ts", "src/core/events/index.ts"],
        ),
    ] {
        let mut fixture = fixture(module, &paths);
        fixture.add_entity(
            40,
            "import {value} from './events';",
            fixture.primary_file,
            EntityKind::Module,
            None,
        );
        fixture.document.entities.last_mut().unwrap().language = "typescript".to_owned();
        let output = ResolutionEngine::default()
            .apply_document(
                fixture.document.clone(),
                ResolverFactContext::new(fixture.content_hash),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(
            matches!(
                output.occurrences[0].target,
                OccurrenceTarget::Unresolved { .. }
            ),
            "{module}"
        );
        assert!(output.relations.is_empty());
        assert_eq!(output.skipped_regions, fixture.document.skipped_regions);
    }
}

#[test]
fn stale_or_duplicate_native_claims_cannot_select_modules() {
    for duplicate in [false, true] {
        let mut fixture = fixture("./events", &["src/core/events.ts"]);
        let original = &fixture.document.extensions[0];
        let mut source = original.evidence.source.clone().unwrap();
        if !duplicate {
            source = SourceRef::new(
                source.repository(),
                source.generation(),
                source.span(),
                content_hash(b"stale"),
                None,
            );
        }
        let claim = rootlight_ir::TypeScriptModuleImport {
            literal: SourceSpan::new(fixture.primary_file, 20, 29).unwrap(),
            module: "./other".to_owned(),
        };
        let changed = rootlight_ir::new_typescript_module_import_envelope(
            original.repository,
            original.generation,
            original.provenance,
            source,
            &claim,
        )
        .unwrap();
        if duplicate {
            fixture.document.extensions.push(changed);
        } else {
            fixture.document.extensions[0] = changed;
        }
        let result = ResolutionEngine::default().apply_document(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        );
        if duplicate {
            let output = result.unwrap();
            assert!(matches!(
                output.occurrences[0].target,
                OccurrenceTarget::Unresolved { .. }
            ));
            assert!(output.relations.is_empty());
        } else {
            assert!(matches!(result, Err(ResolutionError::InvalidDocument(_))));
        }
    }
}

#[test]
fn old_module_certainty_is_retracted_before_exhausted_bounded_selection() {
    let mut fixture = fixture("./events", &["src/core/events.ts"]);
    let context = ResolverFactContext::new(fixture.content_hash);
    let cancellation = Cancellation::new();
    fixture.document = ResolutionEngine::default()
        .apply_document(fixture.document, context, &cancellation)
        .unwrap();
    let competing = fixture.add_file(3, "src/core/events.tsx");
    fixture.document.files.last_mut().unwrap().language = "typescript".to_owned();
    fixture.add_entity(12, "events.tsx", competing, EntityKind::Module, None);
    let entity = fixture.document.entities.last_mut().unwrap();
    entity.language = "typescript".to_owned();
    entity.evidence.source = fixture
        .document
        .files
        .last()
        .unwrap()
        .evidence
        .source
        .clone();
    let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(1, 1).unwrap());
    let (output, estimate) = engine
        .apply_document_bounded(fixture.document, context, &cancellation)
        .unwrap();
    assert!(!estimate.fits());
    assert!(matches!(
        output.occurrences[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(output.relations.is_empty());
    assert_eq!(output.skipped_regions[0].detail, "unresolved-import-target");
    assert_eq!(output.skipped_regions[0].provenance, fixture.provenance);
}

#[test]
fn relative_directory_intent_cannot_bind_a_same_stem_file() {
    for (module, decoy, index) in [
        (
            "./events/",
            "src/core/events.ts",
            "src/core/events/index.ts",
        ),
        (
            "./events/.",
            "src/core/events.ts",
            "src/core/events/index.ts",
        ),
        ("./", "src/core.ts", "src/core/index.ts"),
        ("../", "src.ts", "src/index.ts"),
        (".", "src/core.ts", "src/core/index.ts"),
        ("..", "src.ts", "src/index.ts"),
    ] {
        for include_index in [false, true] {
            let paths = if include_index {
                vec![decoy, index]
            } else {
                vec![decoy]
            };
            let fixture = fixture(module, &paths);
            let output = ResolutionEngine::default()
                .apply_document(
                    fixture.document,
                    ResolverFactContext::new(fixture.content_hash),
                    &Cancellation::new(),
                )
                .unwrap();
            if include_index {
                assert_eq!(
                    output.occurrences[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: SymbolId::from_bytes([12; 20]),
                    },
                    "{module}"
                );
            } else {
                assert!(
                    matches!(
                        output.occurrences[0].target,
                        OccurrenceTarget::Unresolved { .. }
                    ),
                    "{module}"
                );
            }
        }
    }
}

const PATHS: &[u8] = br#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/v3/*"]}}}"#;

fn add_config(fixture: &mut Fixture, identity: u8, path: &str, bytes: &[u8]) -> FileId {
    let id = fixture.add_file(identity, path);
    let file = fixture.document.files.last_mut().unwrap();
    file.language = "typescript".to_owned();
    file.content_hash = content_hash(bytes);
    file.byte_length = u64::try_from(bytes.len()).unwrap();
    file.evidence.source = Some(source_ref(
        file.repository,
        file.generation,
        id,
        file.content_hash,
        0,
        file.byte_length,
    ));
    id
}

fn configured(
    document: NormalizedIrDocument,
    config: FileId,
    bytes: &[u8],
    limits: ResolutionLimits,
) -> Result<
    (
        NormalizedIrDocument,
        rootlight_resolve::ResolutionWorkEstimate,
    ),
    rootlight_resolve::TypeScriptConfigError,
> {
    ResolutionEngine::new(limits).apply_document_bounded_with_typescript_context(
        document,
        ResolverFactContext::new(content_hash(b"configured-fixture")),
        &[],
        &[],
        &[],
        &[rootlight_resolve::TypeScriptConfigInput::new(config, bytes)],
        &Cancellation::new(),
    )
}

#[test]
fn configured_native_modules_retain_config_source_and_do_not_bind_names() {
    let mut fixture = fixture("v3/currentInstance", &["src/v3/currentInstance.ts"]);
    let config = add_config(&mut fixture, 50, "tsconfig.json", PATHS);
    fixture.validate();
    let source = fixture
        .document
        .files
        .last()
        .unwrap()
        .evidence
        .source
        .clone()
        .unwrap();
    let (output, estimate) =
        configured(fixture.document, config, PATHS, ResolutionLimits::default()).unwrap();
    assert!(estimate.fits());
    assert_eq!(
        output.occurrences[0].target,
        OccurrenceTarget::Resolved {
            symbol: SymbolId::from_bytes([11; 20])
        }
    );
    assert_eq!(
        output
            .relations
            .iter()
            .filter(|row| row.predicate == RelationPredicate::Imports)
            .count(),
        1
    );
    assert!(
        output
            .relations
            .iter()
            .all(|row| row.predicate != RelationPredicate::Calls)
    );
    let proof = output
        .provenance
        .iter()
        .find(|row| row.id == output.occurrences[0].provenance)
        .unwrap();
    assert_eq!(
        proof.rule.as_deref(),
        Some("typescript-configured-module-import-v1.indexed_snapshot")
    );
    assert!(proof.evidence_sources.contains(&source));
    assert!(proof.derivation_parents.contains(&FactRef::File(config)));
    assert_eq!(source.content_hash(), content_hash(PATHS));
    assert_eq!(
        output.skipped_regions[0].reason,
        SkippedRegionReason::MissingBuildContext
    );
}

#[test]
fn inherited_config_provenance_replay_and_short_work_preserve_both_source_authorities() {
    let child_bytes = br#"{"extends":"../tsconfig.json","compilerOptions":{"types":["node"]}}"#;
    let mut fixture = fixture("v3/currentInstance", &["src/v3/currentInstance.ts"]);
    fixture
        .document
        .files
        .iter_mut()
        .find(|file| file.id == fixture.primary_file)
        .unwrap()
        .path = "test/main.ts".to_owned();
    let root = add_config(&mut fixture, 50, "tsconfig.json", PATHS);
    let child = add_config(&mut fixture, 51, "test/tsconfig.json", child_bytes);
    let inputs = [
        rootlight_resolve::TypeScriptConfigInput::new(root, PATHS),
        rootlight_resolve::TypeScriptConfigInput::new(child, child_bytes),
    ];
    let apply = |document, limit| {
        ResolutionEngine::new(limit).apply_document_bounded_with_typescript_context(
            document,
            ResolverFactContext::new(fixture.content_hash),
            &[],
            &[],
            &[],
            &inputs,
            &Cancellation::new(),
        )
    };
    let (full, floor) = apply(fixture.document.clone(), ResolutionLimits::default()).unwrap();
    assert!(matches!(
        full.occurrences[0].target,
        OccurrenceTarget::Resolved { .. }
    ));
    let proof = full
        .provenance
        .iter()
        .find(|proof| proof.id == full.occurrences[0].provenance)
        .unwrap();
    for id in [root, child] {
        let file = full.files.iter().find(|file| file.id == id).unwrap();
        assert!(
            proof
                .evidence_sources
                .contains(file.evidence.source.as_ref().unwrap())
        );
        assert!(proof.derivation_parents.contains(&FactRef::File(id)));
    }
    let (exact, _) = apply(
        fixture.document.clone(),
        ResolutionLimits::with_work_limit(1, floor.required).unwrap(),
    )
    .unwrap();
    assert_eq!(exact.occurrences[0].target, full.occurrences[0].target);
    let (short, estimate) = apply(
        full.clone(),
        ResolutionLimits::with_work_limit(1, floor.required - 1).unwrap(),
    )
    .unwrap();
    assert!(!estimate.fits());
    assert!(matches!(
        short.occurrences[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(short.relations.is_empty());
    assert_eq!(short.skipped_regions[0].detail, "unresolved-import-target");
    let (replay, _) = apply(full.clone(), ResolutionLimits::default()).unwrap();
    assert_eq!(replay, full);
    assert_eq!(fixture.document.entities, full.entities);
    let (withdrawn, _) = ResolutionEngine::default()
        .apply_document_bounded_with_typescript_context(
            full,
            ResolverFactContext::new(fixture.content_hash),
            &[],
            &[],
            &[],
            &[rootlight_resolve::TypeScriptConfigInput::new(
                child,
                child_bytes,
            )],
            &Cancellation::new(),
        )
        .unwrap();
    assert!(matches!(
        withdrawn.occurrences[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(withdrawn.relations.is_empty());
}

#[test]
fn bare_dot_directory_competition_cannot_retain_or_donate_an_exact_target() {
    for module in [".", ".."] {
        let candidates = if module == "." {
            vec!["src/core/index.ts", "src/core/index.d.ts"]
        } else {
            vec!["src/index.ts", "src/index.d.ts"]
        };
        let fixture = fixture(module, &candidates);
        let output = ResolutionEngine::default()
            .apply_document(
                fixture.document,
                ResolverFactContext::new(fixture.content_hash),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(matches!(
            output.occurrences[0].target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(output.relations.is_empty());
        assert_eq!(output.skipped_regions[0].detail, "unresolved-import-target");
    }
}

#[test]
fn configured_modules_decline_unsupported_missing_external_and_competing_targets() {
    for (module, targets, bytes) in [
        ("magic-string", vec!["magic-string.ts"], PATHS),
        (
            "v3",
            vec!["src/v3/index.ts"],
            br#"{"compilerOptions":{"paths":{"v3":["src/v3/*"]}}}"#.as_slice(),
        ),
        (
            "v3",
            vec!["src/v3/index.ts"],
            br#"{"compilerOptions":{"paths":{"v*3":["src/v3/*"]}}}"#.as_slice(),
        ),
        ("v3/currentInstance", vec![], PATHS),
        (
            "v3/currentInstance",
            vec!["src/v3/currentInstance.ts", "src/v3/currentInstance.tsx"],
            PATHS,
        ),
        (
            "v3/currentInstance",
            vec![
                "src/v3/currentInstance.ts",
                "src/v3/currentInstance/index.ts",
            ],
            PATHS,
        ),
        (
            "v3/currentInstance",
            vec!["src/v3/currentInstance.ts"],
            br#"{"extends":"./other.json","compilerOptions":{"paths":{"v3/*":["src/v3/*"]}}}"#
                .as_slice(),
        ),
        (
            "v3/currentInstance",
            vec!["src/v3/currentInstance.ts"],
            b"{".as_slice(),
        ),
        (
            "v3/currentInstance",
            vec!["src/v3/currentInstance.ts"],
            br#"{"compilerOptions":{"baseUrl":"."}}"#.as_slice(),
        ),
    ] {
        let mut fixture = fixture(module, &targets);
        let config = add_config(&mut fixture, 50, "tsconfig.json", bytes);
        fixture.validate();
        let (output, _) =
            configured(fixture.document, config, bytes, ResolutionLimits::default()).unwrap();
        assert!(
            matches!(
                output.occurrences[0].target,
                OccurrenceTarget::Unresolved { .. }
            ),
            "{module}"
        );
        assert!(output.relations.is_empty());
        assert_eq!(output.skipped_regions[0].detail, "unresolved-import-target");
    }
}

#[test]
fn configured_imports_retract_before_work_refusal_and_missing_context() {
    let mut fixture = fixture("v3/currentInstance", &["src/v3/currentInstance.ts"]);
    let config = add_config(&mut fixture, 50, "tsconfig.json", PATHS);
    let (resolved, _) =
        configured(fixture.document, config, PATHS, ResolutionLimits::default()).unwrap();
    for budget in [1, 2] {
        let (output, estimate) = configured(
            resolved.clone(),
            config,
            PATHS,
            ResolutionLimits::with_work_limit(1, budget).unwrap(),
        )
        .unwrap();
        assert!(!estimate.fits());
        assert!(matches!(
            output.occurrences[0].target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(output.relations.is_empty());
        assert_eq!(output.skipped_regions[0].detail, "unresolved-import-target");
    }
    let output = ResolutionEngine::default()
        .apply_document(
            resolved,
            ResolverFactContext::new(content_hash(b"none")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(matches!(
        output.occurrences[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(output.relations.is_empty());
}

#[test]
fn configured_context_exact_work_floor_and_replay_are_stable() {
    let mut fixture = fixture("v3/currentInstance", &["src/v3/currentInstance.ts"]);
    let config = add_config(&mut fixture, 50, "tsconfig.json", PATHS);
    let (full, floor) = configured(
        fixture.document.clone(),
        config,
        PATHS,
        ResolutionLimits::default(),
    )
    .unwrap();
    let (exact, exact_estimate) = configured(
        fixture.document.clone(),
        config,
        PATHS,
        ResolutionLimits::with_work_limit(1, floor.required).unwrap(),
    )
    .unwrap();
    assert!(exact_estimate.fits());
    assert_eq!(exact.occurrences[0].target, full.occurrences[0].target);
    let (short, short_estimate) = configured(
        full.clone(),
        config,
        PATHS,
        ResolutionLimits::with_work_limit(1, floor.required - 1).unwrap(),
    )
    .unwrap();
    assert!(!short_estimate.fits());
    assert!(matches!(
        short.occurrences[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(short.relations.is_empty());
    let (replay, _) = configured(full.clone(), config, PATHS, ResolutionLimits::default()).unwrap();
    assert_eq!(full, replay);
    assert_eq!(fixture.document.entities, full.entities);
}

#[test]
fn configured_import_source_inputs_reject_unknown_file_and_stale_bytes() {
    let mut fixture = fixture("v3/currentInstance", &["src/v3/currentInstance.ts"]);
    let config = add_config(&mut fixture, 50, "tsconfig.json", PATHS);
    for (id, bytes) in [
        (FileId::from_bytes([99; 20]), PATHS),
        (config, b"stale".as_slice()),
    ] {
        assert!(matches!(
            configured(
                fixture.document.clone(),
                id,
                bytes,
                ResolutionLimits::default()
            ),
            Err(rootlight_resolve::TypeScriptConfigError::SourceIdentity)
        ));
    }
}

#[test]
fn configured_target_competitors_retract_a_previously_resolved_import() {
    let mut fixture = fixture("v3/currentInstance", &["src/v3/currentInstance.ts"]);
    let config = add_config(&mut fixture, 50, "tsconfig.json", PATHS);
    fixture.document = configured(fixture.document, config, PATHS, ResolutionLimits::default())
        .unwrap()
        .0;
    let competitor = fixture.add_file(3, "src/v3/currentInstance.tsx");
    fixture.document.files.last_mut().unwrap().language = "typescript".to_owned();
    fixture.add_entity(
        12,
        "currentInstance.tsx",
        competitor,
        EntityKind::Module,
        None,
    );
    let entity = fixture.document.entities.last_mut().unwrap();
    entity.language = "typescript".to_owned();
    entity.evidence.source = fixture
        .document
        .files
        .iter()
        .find(|file| file.id == competitor)
        .unwrap()
        .evidence
        .source
        .clone();
    for limits in [
        ResolutionLimits::default(),
        ResolutionLimits::with_work_limit(1, 1).unwrap(),
    ] {
        let (output, _) = configured(fixture.document.clone(), config, PATHS, limits).unwrap();
        assert!(matches!(
            output.occurrences[0].target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(output.relations.is_empty());
        assert_eq!(output.skipped_regions[0].detail, "unresolved-import-target");
    }
}

#[test]
fn empty_config_context_preserves_legacy_behavior_with_irrelevant_config_inventory() {
    for native_claim in [false, true] {
        let mut fixture = fixture("./events", &["src/core/events.ts"]);
        for index in 0..129 {
            add_config(
                &mut fixture,
                u8::try_from(index + 60).unwrap(),
                &format!("config/{index}/tsconfig.json"),
                PATHS,
            );
        }
        if !native_claim {
            fixture.document.extensions.clear();
            fixture.document.occurrences.clear();
            fixture.document.skipped_regions.clear();
        }
        fixture.validate();
        let engine = ResolutionEngine::default();
        let context = ResolverFactContext::new(content_hash(b"empty-context"));
        let cancellation = Cancellation::new();
        let expected = engine
            .apply_document_bounded(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let actual = engine
            .apply_document_bounded_with_typescript_context(
                fixture.document,
                context,
                &[],
                &[],
                &[],
                &[],
                &cancellation,
            )
            .unwrap();
        assert_eq!(actual, expected);
    }
}
