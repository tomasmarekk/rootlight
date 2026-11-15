//! Computed Method source identities cannot become evaluated property bindings.
//! Their own Definitions remain queryable while ordinary spelling candidates
//! and previously stored candidate edges obey the exact marker fence.

use super::*;

const MARKER: &str = "typescript.computed_source_method.definition";

fn fixture(spelling: &str, role: OccurrenceRole, marked: bool) -> Fixture {
    let mut fixture = Fixture::new();
    let method = fixture.add_entity(
        10,
        "<computed-method>",
        fixture.primary_file,
        EntityKind::Method,
        None,
    );
    let entity = &mut fixture.document.entities[0];
    entity.language = "typescript".to_owned();
    entity.display_name = "[Symbol.iterator]".to_owned();
    entity.qualified_name = "iterable::<computed-method>".to_owned();
    entity.flags = vec![EntityFlag::Synthetic];
    fixture.document.files[0].language = "typescript".to_owned();
    fixture.document.provenance[0].language = "typescript".to_owned();
    fixture.add_occurrence(20, spelling, fixture.primary_file, role, None);
    fixture.document.occurrences[0].syntax_kind = match role {
        OccurrenceRole::CallSite => "typescript.identifier.call",
        OccurrenceRole::TypeUse => "typescript.type_identifier.reference",
        _ => "typescript.identifier.reference",
    }
    .to_owned();
    fixture.add_occurrence(
        21,
        "[Symbol.iterator]",
        fixture.primary_file,
        OccurrenceRole::Definition,
        None,
    );
    let definition = &mut fixture.document.occurrences[1];
    definition.syntax_kind = if marked {
        MARKER
    } else {
        "typescript.property_identifier.definition"
    }
    .to_owned();
    definition.target = OccurrenceTarget::Resolved { symbol: method };
    fixture.validate();
    fixture
}

#[test]
fn computed_methods_do_not_donate_canonical_display_or_qualified_name_candidates() {
    for name in [
        "<computed-method>",
        "[Symbol.iterator]",
        "iterable::<computed-method>",
    ] {
        for role in [
            OccurrenceRole::Reference,
            OccurrenceRole::CallSite,
            OccurrenceRole::TypeUse,
        ] {
            let fixture = fixture(name, role, true);
            let engine = ResolutionEngine::default();
            let batch = engine
                .resolve(&fixture.document, &Cancellation::new())
                .unwrap();
            assert_eq!(batch.decisions.len(), 1);
            assert!(matches!(
                batch.decisions[0].outcome,
                ResolutionOutcome::Unresolved { .. }
            ));
            assert!(batch.decisions[0].explanation.candidates.is_empty());
            let definition = fixture.document.occurrences[1].clone();
            let output = engine
                .apply_document(
                    fixture.document,
                    ResolverFactContext::new(fixture.content_hash),
                    &Cancellation::new(),
                )
                .unwrap();
            assert!(output.occurrences.contains(&definition));
            assert!(output.relations.is_empty());
        }
    }
    let ordinary = fixture("<computed-method>", OccurrenceRole::Reference, false);
    let decision = ResolutionEngine::default()
        .resolve(&ordinary.document, &Cancellation::new())
        .unwrap();
    assert!(
        decision.decisions[0]
            .explanation
            .candidates
            .iter()
            .any(|candidate| candidate.symbol == SymbolId::from_bytes([10; 20])),
        "the exclusion belongs to the certified marker, not every Synthetic Method"
    );
}

#[test]
fn computed_method_candidates_are_removed_before_work_limits_without_losing_ordinary_candidates() {
    for role in [
        OccurrenceRole::Reference,
        OccurrenceRole::CallSite,
        OccurrenceRole::TypeUse,
    ] {
        let mut fixture = fixture("<computed-method>", role, true);
        let ordinary = fixture.add_entity(
            11,
            "<computed-method>",
            fixture.primary_file,
            EntityKind::Method,
            None,
        );
        fixture.document.entities[1].language = "typescript".to_owned();
        fixture.document.entities[1].flags = vec![EntityFlag::Synthetic];
        let marked = SymbolId::from_bytes([10; 20]);
        let site = &mut fixture.document.occurrences[0];
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![marked, ordinary],
            total_count: 3,
            completeness: CoverageStatus::Bounded,
        };
        let source = site.source.clone();
        fixture.document.relations.push(RelationRecord {
            id: FactId::from_bytes([30; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            subject: RelationEndpoint::Occurrence(site.id),
            object: RelationEndpoint::Entity(marked),
            predicate: if role == OccurrenceRole::CallSite {
                RelationPredicate::DispatchCandidate
            } else {
                RelationPredicate::RefersTo
            },
            provenance: fixture.provenance,
            confidence: Confidence::new(0).unwrap(),
            evidence_kind: EvidenceKind::Derived,
            evidence: FactEvidence {
                source: Some(source.clone()),
                derivation: vec![FactRef::Fact(site.id)],
            },
        });
        if role == OccurrenceRole::TypeUse {
            let mut resolver_edge = fixture.document.relations.last().unwrap().clone();
            resolver_edge.predicate = RelationPredicate::UsesType;
            resolver_edge.id = rootlight_ir::derive_relation_record_id(&resolver_edge).unwrap();
            fixture.document.relations.push(resolver_edge);
        }
        let mut ordinary_edge = fixture.document.relations.last().unwrap().clone();
        ordinary_edge.object = RelationEndpoint::Entity(ordinary);
        ordinary_edge.id = rootlight_ir::derive_relation_record_id(&ordinary_edge).unwrap();
        fixture.document.relations.push(ordinary_edge);
        fixture.validate();
        let engine = ResolutionEngine::new(
            ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, 1).unwrap(),
        );
        let (output, estimate) = engine
            .apply_document_bounded(
                fixture.document,
                ResolverFactContext::new(fixture.content_hash),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(!estimate.fits());
        let site = output
            .occurrences
            .iter()
            .find(|o| o.role == role && o.source == source)
            .unwrap();
        assert_eq!(
            site.target,
            OccurrenceTarget::Candidates {
                symbols: vec![ordinary],
                total_count: 2,
                completeness: CoverageStatus::Bounded
            }
        );
        assert!(
            !output
                .relations
                .iter()
                .any(|r| r.object == RelationEndpoint::Entity(marked))
        );
        assert!(
            output.relations.iter().any(|relation| relation.object
                == RelationEndpoint::Entity(ordinary)
                && relation.subject == RelationEndpoint::Occurrence(site.id)),
            "ordinary candidate edges retain the remapped source site"
        );
    }
}
