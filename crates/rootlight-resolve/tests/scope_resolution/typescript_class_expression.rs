//! Expression-local Class names need producer-owned binding evidence.
//! Generic spelling lookup cannot recover lexical visibility from a semantic
//! container; native/project resolved targets remain authoritative.

use super::*;

const EXPRESSION_NAME: &str = "typescript.class_expression.type_identifier.definition";
const TEXT: &str = "let h = class Set { self: Set }; Set; type T=Set; Set();";

fn class_fixture(marker: &str, role: OccurrenceRole, cross_file: bool) -> Fixture {
    let mut fixture = Fixture::new();
    let text = if marker == EXPRESSION_NAME {
        TEXT
    } else {
        "class Set { self: Set }; Set; type T=Set; Set();"
    };
    let raw = format!("{text:<64}");
    assert_eq!(raw.len(), usize::try_from(SOURCE_BYTES).unwrap());
    fixture.content_hash = content_hash(raw.as_bytes());
    let module = fixture.add_entity(9, "module", fixture.primary_file, EntityKind::Module, None);
    let class = fixture.add_entity(
        10,
        "Set",
        fixture.primary_file,
        EntityKind::Class,
        Some(module),
    );
    let file = if cross_file {
        fixture.add_file(2, "src/other.ts")
    } else {
        fixture.primary_file
    };
    let reference = fixture.add_occurrence(20, "Set", file, role, (!cross_file).then_some(module));
    fixture.add_occurrence(
        21,
        "Set",
        fixture.primary_file,
        OccurrenceRole::Definition,
        Some(module),
    );
    let full_source = |file, start, end| {
        source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            fixture.content_hash,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
    };
    for file in &mut fixture.document.files {
        file.language = "typescript".to_owned();
        file.path = if file.id == fixture.primary_file {
            "src/main.ts"
        } else {
            "src/other.ts"
        }
        .to_owned();
        file.content_hash = fixture.content_hash;
        file.evidence.source = Some(full_source(file.id, 0, raw.len()));
    }
    for provenance in &mut fixture.document.provenance {
        provenance.language = "typescript".to_owned();
        provenance.tier = AnalysisTier::TierD;
        provenance.input_sources = fixture
            .document
            .files
            .iter()
            .map(|file| full_source(file.id, 0, raw.len()))
            .collect();
        provenance.evidence_sources = provenance.input_sources.clone();
    }
    let class_start = text.find("class Set").unwrap();
    let class_end = text.find("};").unwrap() + 1;
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
        entity.tier = AnalysisTier::TierD;
        entity.evidence.source = Some(if entity.id == class {
            full_source(fixture.primary_file, class_start, class_end)
        } else {
            full_source(fixture.primary_file, 0, raw.len())
        });
    }
    for site in &mut fixture.document.occurrences {
        let start = if site.id != reference {
            class_start + "class ".len()
        } else {
            match role {
                OccurrenceRole::Reference => text.find("; Set;").unwrap() + 2,
                OccurrenceRole::TypeUse => text.find("T=Set").unwrap() + 2,
                OccurrenceRole::CallSite => text.rfind("Set").unwrap(),
                _ => panic!("only authored expression-name uses"),
            }
        };
        site.source = full_source(site.file, start, start + 3);
        site.evidence.source = Some(site.source.clone());
        if site.id == reference {
            site.syntax_kind = match role {
                OccurrenceRole::Reference => "typescript.identifier.reference",
                OccurrenceRole::TypeUse => "typescript.type_identifier.reference",
                OccurrenceRole::CallSite => "typescript.identifier.call",
                _ => unreachable!(),
            }
            .to_owned();
        } else {
            site.syntax_kind = marker.to_owned();
            site.target = OccurrenceTarget::Resolved { symbol: class };
            site.evidence.source = Some(full_source(fixture.primary_file, class_start, class_end));
        }
    }
    fixture.validate();
    fixture
}

fn selected_occurrence<'a>(
    document: &'a NormalizedIrDocument,
    role: OccurrenceRole,
    source: &SourceRef,
) -> &'a OccurrenceRecord {
    let selected = document
        .occurrences
        .iter()
        .filter(|site| site.role == role && &site.source == source)
        .collect::<Vec<_>>();
    assert_eq!(
        selected.len(),
        1,
        "the authored source occurrence survives normalization exactly once"
    );
    selected[0]
}

#[test]
fn expression_name_definitions_require_producer_owned_targets() {
    for role in [
        OccurrenceRole::Reference,
        OccurrenceRole::TypeUse,
        OccurrenceRole::CallSite,
    ] {
        for cross_file in [false, true] {
            for preexisting_candidate in [false, true] {
                let mut fixture = class_fixture(EXPRESSION_NAME, role, cross_file);
                let class = fixture.document.entities[1].id;
                if preexisting_candidate {
                    fixture.document.occurrences[0].target = OccurrenceTarget::Candidates {
                        symbols: vec![class],
                        total_count: 1,
                        completeness: CoverageStatus::Complete,
                    };
                }
                fixture.validate();
                let source = fixture.document.occurrences[0].source.clone();
                let engine = ResolutionEngine::default();
                let cancellation = Cancellation::new();
                let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
                assert_eq!(batch.decisions.len(), 1);
                let decision = &batch.decisions[0];
                assert!(matches!(
                    decision.outcome,
                    ResolutionOutcome::Unresolved { .. }
                ));
                assert!(decision.explanation.candidates.is_empty());
                assert_eq!(decision.explanation.rejected_total, 1);
                assert_eq!(decision.explanation.rejected_candidates.len(), 1);
                assert_eq!(decision.explanation.rejected_candidates[0].symbol, class);
                assert_eq!(
                    decision.explanation.rejected_candidates[0].reason,
                    if role == OccurrenceRole::CallSite {
                        RejectionReason::TargetKindMismatch
                    } else {
                        RejectionReason::MissingLexicalEvidence
                    }
                );
                let context = ResolverFactContext::new(fixture.content_hash);
                let applied = engine
                    .apply(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                assert!(matches!(
                    selected_occurrence(&applied.document, role, &source).target,
                    OccurrenceTarget::Unresolved { .. }
                ));
                let streamed = engine
                    .apply_document(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let (bounded, estimate) = engine
                    .apply_document_bounded(fixture.document, context, &cancellation)
                    .unwrap();
                assert!(estimate.fits());
                assert_eq!(bounded, streamed);
                assert_eq!(streamed, applied.document);
            }
        }
    }
    mixed_candidates_survive_exhausted_work();
}

fn mixed_candidates_survive_exhausted_work() {
    let mut fixture = class_fixture(EXPRESSION_NAME, OccurrenceRole::Reference, false);
    let marked = fixture.document.entities[1].id;
    let ordinary_file = fixture.add_file(2, "src/ordinary.ts");
    let raw = format!("{:<64}", "class Set {};");
    let hash = content_hash(raw.as_bytes());
    let source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        ordinary_file,
        hash,
        0,
        64,
    );
    let file = fixture.document.files.last_mut().unwrap();
    file.language = "typescript".to_owned();
    file.content_hash = hash;
    file.evidence.source = Some(source.clone());
    fixture.document.provenance[0]
        .input_sources
        .push(source.clone());
    fixture.document.provenance[0].evidence_sources.push(source);
    let ordinary = fixture.add_entity(11, "Set", ordinary_file, EntityKind::Class, None);
    let entity = fixture.document.entities.last_mut().unwrap();
    entity.language = "typescript".to_owned();
    entity.tier = AnalysisTier::TierD;
    entity.evidence.source = Some(source_ref(
        fixture.document.repository,
        fixture.document.generation,
        ordinary_file,
        hash,
        0,
        12,
    ));
    let site = &mut fixture.document.occurrences[0];
    site.target = OccurrenceTarget::Candidates {
        symbols: vec![marked, ordinary],
        total_count: 2,
        completeness: CoverageStatus::Complete,
    };
    let source = site.source.clone();
    for (identity, target) in [(30, marked), (31, ordinary)] {
        fixture.document.relations.push(RelationRecord {
            id: FactId::from_bytes([identity; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            subject: RelationEndpoint::Occurrence(site.id),
            object: RelationEndpoint::Entity(target),
            predicate: RelationPredicate::RefersTo,
            provenance: fixture.provenance,
            confidence: Confidence::new(0).unwrap(),
            evidence_kind: EvidenceKind::Derived,
            evidence: FactEvidence {
                source: Some(source.clone()),
                derivation: vec![FactRef::Fact(site.id)],
            },
        });
    }
    fixture.validate();
    let engine = ResolutionEngine::new(
        ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, 1).unwrap(),
    );
    let (bounded, estimate) = engine
        .apply_document_bounded(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(
        !estimate.fits(),
        "the spelling pass cannot run in this budget"
    );
    assert_eq!(
        selected_occurrence(&bounded, OccurrenceRole::Reference, &source).target,
        OccurrenceTarget::Candidates {
            symbols: vec![ordinary],
            total_count: 1,
            completeness: CoverageStatus::Complete
        }
    );
    assert!(
        !bounded
            .relations
            .iter()
            .any(|edge| edge.object == RelationEndpoint::Entity(marked))
    );
    let retained = bounded
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.object == RelationEndpoint::Entity(ordinary)
        })
        .collect::<Vec<_>>();
    assert_eq!(retained.len(), 1);
    assert_eq!(
        retained[0].subject,
        RelationEndpoint::Occurrence(
            selected_occurrence(&bounded, OccurrenceRole::Reference, &source).id
        )
    );
}

#[test]
fn ordinary_class_definitions_remain_generic_candidates() {
    for role in [OccurrenceRole::Reference, OccurrenceRole::TypeUse] {
        let fixture = class_fixture("typescript.type_identifier.definition", role, false);
        let class = fixture.document.entities[1].id;
        let batch = ResolutionEngine::default()
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap();
        assert_eq!(batch.decisions.len(), 1);
        assert!(
            matches!(&batch.decisions[0].outcome, ResolutionOutcome::Candidates { symbols, total_count: 1, completeness: CoverageStatus::Complete, .. } if symbols == &[class])
        );
        assert!(
            batch.decisions[0]
                .explanation
                .rejected_candidates
                .is_empty()
        );
    }
    let fixture = class_fixture(
        "typescript.type_identifier.definition",
        OccurrenceRole::CallSite,
        false,
    );
    let class = fixture.document.entities[1].id;
    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert_eq!(batch.decisions.len(), 1);
    assert!(matches!(
        batch.decisions[0].outcome,
        ResolutionOutcome::Unresolved { .. }
    ));
    assert_eq!(batch.decisions[0].explanation.rejected_candidates.len(), 1);
    assert_eq!(
        batch.decisions[0].explanation.rejected_candidates[0].symbol,
        class
    );
    assert_eq!(
        batch.decisions[0].explanation.rejected_candidates[0].reason,
        RejectionReason::TargetKindMismatch
    );
}

#[test]
fn producer_resolved_expression_names_survive_resolution_application() {
    let mut fixture = class_fixture(EXPRESSION_NAME, OccurrenceRole::TypeUse, false);
    let class = fixture.document.entities[1].id;
    let start = TEXT.find("self: Set").unwrap() + "self: ".len();
    let site = &mut fixture.document.occurrences[0];
    site.source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        u64::try_from(start).unwrap(),
        u64::try_from(start + 3).unwrap(),
    );
    site.evidence.source = Some(site.source.clone());
    site.target = OccurrenceTarget::Resolved { symbol: class };
    fixture.validate();
    let original = fixture.document.occurrences.clone();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let context = ResolverFactContext::new(fixture.content_hash);
    assert!(
        engine
            .resolve(&fixture.document, &cancellation)
            .unwrap()
            .decisions
            .is_empty()
    );
    let applied = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let streamed = engine
        .apply_document(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let (bounded, estimate) = engine
        .apply_document_bounded(fixture.document, context, &cancellation)
        .unwrap();
    assert_eq!(estimate.required, 0);
    assert_eq!(bounded, streamed);
    assert_eq!(streamed, applied.document);
    assert_eq!(bounded.occurrences, original);
}
