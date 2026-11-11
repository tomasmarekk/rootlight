//! Native TypeScript module proofs cannot borrow spelling or extension precedence.
//! Fixtures exercise the same source-owned import claim across full and bounded
//! application, including mandatory retraction when another target appears.

use super::*;
use rootlight_ir::{FactDomain, SkippedRegion, SkippedRegionReason, derive_skipped_region_id};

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
