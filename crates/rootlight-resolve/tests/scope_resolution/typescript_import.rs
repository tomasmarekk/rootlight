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

fn project_owned_fixture(module: &str, targets: &[&str]) -> Fixture {
    let mut fixture = fixture(module, targets);
    fixture.document.version = rootlight_ir::NormalizedIrVersion::V1_3;
    let mut parser = fixture.document.provenance[0].clone();
    parser.tier = AnalysisTier::TierD;
    parser.id = rootlight_ir::derive_provenance_record_id(&parser).unwrap();
    fixture.provenance = parser.id;
    fixture.document.provenance[0] = parser.clone();
    let site = &mut fixture.document.occurrences[0];
    site.provenance = parser.id;
    fixture.document.extensions[0] = rootlight_ir::new_typescript_module_import_envelope(
        site.repository,
        site.generation,
        parser.id,
        site.source.clone(),
        &rootlight_ir::decode_typescript_module_import_envelope(&fixture.document.extensions[0])
            .unwrap(),
    )
    .unwrap();
    let gap = &mut fixture.document.skipped_regions[0];
    gap.provenance = parser.id;
    gap.id = derive_skipped_region_id(gap).unwrap();
    for file in &mut fixture.document.files {
        let source = file.evidence.source.clone().unwrap();
        let mut project = parser.clone();
        project.producer_kind = ProducerKind::Derivation;
        project.producer =
            ProducerIdentity::new("rootlight-project-semantics", "1.0", fixture.content_hash)
                .unwrap();
        project.tier = AnalysisTier::TierB;
        project.rule = Some("rootlight.project-structural.v1".to_owned());
        project.input_sources = vec![source.clone()];
        project.evidence_sources = vec![source.clone()];
        project.id = rootlight_ir::derive_provenance_record_id(&project).unwrap();
        file.provenance = project.id;
        let entity = fixture
            .document
            .entities
            .iter_mut()
            .find(|entity| entity.container == Some(ContainerRef::File(file.id)))
            .unwrap();
        entity.provenance = project.id;
        entity.canonical_name = file.path.clone();
        entity.display_name = file.path.clone();
        entity.qualified_name = file.path.clone();
        entity.flags = vec![EntityFlag::Synthetic];
        let mut container_identity = vec![1];
        container_identity.extend_from_slice(file.id.as_bytes());
        let mut claim = rootlight_ir::SymbolIdentityClaim {
            symbol: entity.id,
            repository: file.repository,
            language: "typescript".to_owned(),
            kind: EntityKind::Module,
            container: entity.container,
            container_identity,
            declared_identity: file.path.clone(),
            signature_discriminator: Vec::new(),
            build_context_discriminator: project.build_context.digest().as_bytes().to_vec(),
        };
        claim.symbol = claim.derived_symbol();
        entity.id = claim.symbol;
        if file.id == fixture.primary_file {
            site.enclosing = Some(entity.id);
        }
        fixture.document.extensions.push(
            rootlight_ir::new_symbol_identity_claim_envelope(
                &claim,
                file.generation,
                project.id,
                source,
            )
            .unwrap(),
        );
        fixture.document.provenance.push(project);
    }
    site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
    fixture.validate();
    fixture
}

#[test]
fn readonly_resolution_authenticates_applied_imports_without_mutating_their_identity() {
    for project in [false, true] {
        let fixture = if project {
            project_owned_fixture("./events", &["src/core/events.ts"])
        } else {
            fixture("./events", &["src/core/events.ts"])
        };
        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
        let applied = engine
            .apply_document(
                fixture.document,
                ResolverFactContext::new(fixture.content_hash),
                &cancellation,
            )
            .unwrap();
        let original = applied.clone();
        let site = &applied.occurrences[0];
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("import must resolve")
        };
        let batch = engine.resolve(&applied, &cancellation).unwrap();
        assert_eq!(batch.decisions.len(), 1);
        assert_eq!(batch.decisions[0].occurrence, site.id);
        assert_eq!(
            batch.decisions[0].outcome,
            ResolutionOutcome::Resolved {
                symbol,
                confidence: Confidence::new(900).unwrap(),
            }
        );
        assert_eq!(applied, original);
        for refusal in [
            "producer",
            "parent",
            "context",
            "sources",
            "noncanonical",
            "unresolved-rule",
        ] {
            let mut changed = applied.clone();
            changed.relations.clear();
            changed.skipped_regions.clear();
            let mut proof = changed
                .provenance
                .iter()
                .find(|record| record.id == site.provenance)
                .unwrap()
                .clone();
            match refusal {
                "producer" => {
                    proof.producer = ProducerIdentity::new(
                        "unrelated-rule-producer",
                        "1",
                        proof.producer.configuration_hash(),
                    )
                    .unwrap()
                }
                "parent" => proof.derivation_parents.retain(|parent| {
                    *parent
                        != FactRef::Fact(
                            changed
                                .extensions
                                .iter()
                                .find(|envelope| {
                                    envelope.namespace
                                        == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE
                                })
                                .unwrap()
                                .id,
                        )
                }),
                "context" | "noncanonical" => {
                    proof.build_context =
                        BuildContextIdentity::new(content_hash(b"unproved-context"))
                }
                "sources" => proof.input_sources.clear(),
                "unresolved-rule" => {
                    changed.occurrences[0].target = OccurrenceTarget::Unresolved {
                        text_hash: changed.occurrences[0].syntactic_text_hash,
                    }
                }
                _ => unreachable!(),
            }
            if refusal == "noncanonical" {
                *changed
                    .provenance
                    .iter_mut()
                    .find(|record| record.id == site.provenance)
                    .unwrap() = proof;
            } else {
                proof.id = rootlight_ir::derive_provenance_record_id(&proof).unwrap();
                changed.occurrences[0].provenance = proof.id;
                if !changed
                    .provenance
                    .iter()
                    .any(|record| record.id == proof.id)
                {
                    changed.provenance.push(proof);
                }
            }
            changed.occurrences[0].id =
                rootlight_ir::derive_occurrence_record_id(&changed.occurrences[0]).unwrap();
            let before = changed.clone();
            let batch = engine.resolve(&changed, &cancellation).unwrap();
            assert_eq!(batch.decisions.len(), 1, "{refusal}");
            assert_eq!(
                batch.decisions[0].occurrence, changed.occurrences[0].id,
                "{refusal}"
            );
            assert!(
                matches!(
                    batch.decisions[0].outcome,
                    ResolutionOutcome::Unresolved { .. }
                ),
                "{refusal}"
            );
            assert_eq!(changed, before, "{refusal}");
        }
    }
}

#[test]
fn native_imports_compose_with_authenticated_project_modules_and_retract_before_limits() {
    let fixture = project_owned_fixture("./events", &["src/core/events.ts"]);
    let spelling = fixture.document.occurrences[0].syntactic_text_hash;
    assert!(fixture.document.entities.iter().all(|entity| {
        [
            &entity.canonical_name,
            &entity.display_name,
            &entity.qualified_name,
        ]
        .into_iter()
        .all(|name| content_hash(name.as_bytes()) != spelling)
    }));
    let context = ResolverFactContext::new(fixture.content_hash);
    let cancellation = Cancellation::new();
    let engine = ResolutionEngine::default();
    let target = fixture.document.entities[1].id;
    let native = fixture.document.extensions[0].clone();
    let (output, estimate) = engine
        .apply_document_bounded(fixture.document.clone(), context, &cancellation)
        .unwrap();
    assert!(estimate.fits());
    assert_eq!(
        output.occurrences[0].target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    assert_eq!(output.files, fixture.document.files);
    assert_eq!(
        output
            .entities
            .iter()
            .map(|entity| (entity.id, entity))
            .collect::<std::collections::BTreeMap<_, _>>(),
        fixture
            .document
            .entities
            .iter()
            .map(|entity| (entity.id, entity))
            .collect::<std::collections::BTreeMap<_, _>>()
    );
    assert!(output.extensions.contains(&native));
    assert!(
        output
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "typescript-module-import-build-context-unverified")
    );
    assert_eq!(
        engine
            .apply_document(fixture.document.clone(), context, &cancellation)
            .unwrap(),
        output
    );
    assert_eq!(
        engine
            .apply_document(output.clone(), context, &cancellation)
            .unwrap(),
        output
    );

    let mut changed = output;
    let competing =
        project_owned_fixture("./events", &["src/core/events.ts", "src/core/events.tsx"]);
    let new_file = &competing.document.files[2];
    changed.files.push(new_file.clone());
    changed
        .entities
        .push(competing.document.entities[2].clone());
    changed.provenance.push(
        competing
            .document
            .provenance
            .iter()
            .find(|record| record.id == new_file.provenance)
            .unwrap()
            .clone(),
    );
    changed.extensions.extend(
        competing
            .document
            .extensions
            .iter()
            .filter(|envelope| {
                envelope
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == new_file.id)
            })
            .cloned(),
    );
    let (retracted, estimate) =
        ResolutionEngine::new(ResolutionLimits::with_work_limit(1, 1).unwrap())
            .apply_document_bounded(changed, context, &cancellation)
            .unwrap();
    assert!(!estimate.fits());
    assert!(matches!(
        retracted.occurrences[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert_eq!(retracted.occurrences[0].provenance, native.provenance);
    assert!(
        retracted
            .relations
            .iter()
            .all(|edge| edge.predicate != RelationPredicate::Imports)
    );
    assert!(
        retracted
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "unresolved-import-target"
                && gap.provenance == native.provenance)
    );
}

#[test]
fn project_module_imports_require_unique_claims_current_inputs_and_actual_source_owner() {
    for refusal in [
        "missing-claim",
        "duplicate-claim",
        "build-context",
        "input",
        "owner",
    ] {
        let mut fixture = project_owned_fixture("./events", &["src/core/events.ts"]);
        let target = fixture.document.entities[1].id;
        let claim_index = fixture
            .document
            .extensions
            .iter()
            .position(|envelope| {
                envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                    && envelope.evidence.derivation == vec![FactRef::Entity(target)]
            })
            .unwrap();
        let original = fixture.document.extensions[claim_index].clone();
        let mut claim = rootlight_ir::decode_symbol_identity_claim_envelope(&original).unwrap();
        match refusal {
            "missing-claim" => {
                fixture.document.extensions.remove(claim_index);
            }
            "duplicate-claim" => {
                fixture.document.extensions.push(
                    rootlight_ir::new_symbol_identity_claim_envelope(
                        &claim,
                        original.generation,
                        fixture.provenance,
                        original.evidence.source.clone().unwrap(),
                    )
                    .unwrap(),
                );
            }
            "build-context" => {
                claim.build_context_discriminator =
                    content_hash(b"different-build-context").as_bytes().to_vec();
                claim.symbol = claim.derived_symbol();
                fixture.document.entities[1].id = claim.symbol;
                fixture.document.extensions[claim_index] =
                    rootlight_ir::new_symbol_identity_claim_envelope(
                        &claim,
                        original.generation,
                        original.provenance,
                        original.evidence.source.clone().unwrap(),
                    )
                    .unwrap();
            }
            "input" => {
                let record = fixture
                    .document
                    .provenance
                    .iter_mut()
                    .find(|record| record.id == original.provenance)
                    .unwrap();
                record.input_sources =
                    vec![fixture.document.files[0].evidence.source.clone().unwrap()];
                record.id = rootlight_ir::derive_provenance_record_id(record).unwrap();
                fixture.document.files[1].provenance = record.id;
                fixture.document.entities[1].provenance = record.id;
                fixture.document.extensions[claim_index] =
                    rootlight_ir::new_symbol_identity_claim_envelope(
                        &claim,
                        original.generation,
                        record.id,
                        original.evidence.source.clone().unwrap(),
                    )
                    .unwrap();
            }
            "owner" => {
                fixture.document.occurrences[0].enclosing = None;
                fixture.document.occurrences[0].id =
                    rootlight_ir::derive_occurrence_record_id(&fixture.document.occurrences[0])
                        .unwrap();
            }
            _ => unreachable!(),
        }
        fixture.validate();
        let output = ResolutionEngine::default()
            .apply_document(
                fixture.document,
                ResolverFactContext::new(fixture.content_hash),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(
            matches!(
                output.occurrences[0].target,
                OccurrenceTarget::Unresolved { .. }
            ),
            "{refusal}"
        );
        assert!(output.relations.is_empty(), "{refusal}");
        assert!(
            output
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "unresolved-import-target"),
            "{refusal}"
        );
    }
}

#[test]
fn explicit_project_import_edges_must_agree_with_native_module_selection() {
    for conflicting in [false, true] {
        let mut fixture =
            project_owned_fixture("./events", &["src/core/events.ts", "other/events.ts"]);
        let target = fixture.document.entities[if conflicting { 2 } else { 1 }].id;
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            subject: RelationEndpoint::File(fixture.primary_file),
            predicate: RelationPredicate::Imports,
            object: RelationEndpoint::Entity(target),
            confidence: Confidence::new(850).unwrap(),
            evidence_kind: EvidenceKind::Derived,
            provenance: fixture.document.files[0].provenance,
            evidence: FactEvidence {
                source: Some(fixture.document.occurrences[0].source.clone()),
                derivation: Vec::new(),
            },
        };
        edge.id = rootlight_ir::derive_relation_record_id(&edge).unwrap();
        fixture.document.relations.push(edge.clone());
        fixture.validate();
        let output = ResolutionEngine::default()
            .apply_document(
                fixture.document,
                ResolverFactContext::new(fixture.content_hash),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(output.relations.contains(&edge));
        if conflicting {
            assert!(matches!(
                output.occurrences[0].target,
                OccurrenceTarget::Unresolved { .. }
            ));
            assert_eq!(output.relations.len(), 1);
            assert!(
                output
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.detail == "unresolved-import-target")
            );
        } else {
            assert_eq!(
                output.occurrences[0].target,
                OccurrenceTarget::Resolved { symbol: target }
            );
            assert_eq!(
                output
                    .relations
                    .iter()
                    .filter(|edge| edge.predicate == RelationPredicate::Imports)
                    .count(),
                2
            );
        }
    }
}

#[test]
fn project_owned_modules_preserve_missing_external_ambiguity_and_configured_uncertainty() {
    for (module, targets) in [
        ("./events", vec![]),
        ("magic-string", vec!["src/core/magic-string.ts"]),
        (
            "./events",
            vec!["src/core/events.ts", "src/core/events.tsx"],
        ),
        ("v3/currentInstance", vec!["src/v3/currentInstance.ts"]),
    ] {
        let fixture = project_owned_fixture(module, &targets);
        let output = ResolutionEngine::default()
            .apply_document(
                fixture.document,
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
        assert!(output.relations.is_empty(), "{module}");
        assert!(
            output
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "unresolved-import-target")
        );
    }
    let mut fixture = project_owned_fixture("v3/currentInstance", &["src/v3/currentInstance.ts"]);
    let target = fixture.document.entities[1].id;
    let config = add_config(&mut fixture, 50, "tsconfig.json", PATHS);
    let (output, estimate) =
        configured(fixture.document, config, PATHS, ResolutionLimits::default()).unwrap();
    assert!(estimate.fits());
    assert_eq!(
        output.occurrences[0].target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    assert!(
        output
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "typescript-module-import-build-context-unverified")
    );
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
