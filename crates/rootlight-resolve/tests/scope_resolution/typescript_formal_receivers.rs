//! Native formal receiver bindings remain exact across generic resolution paths.
//! Same-spelling sibling Parameters and opaque members cannot replace that proof.

use super::*;

fn fixture() -> Fixture {
    let text = "function f(p){return p.x}function g(p){return p.x}";
    let raw = format!("{text:<64}");
    let mut fixture = Fixture::new();
    fixture.content_hash = content_hash(raw.as_bytes());
    let (repository, generation, file, hash) = (
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
    );
    let source = |start: usize, end: usize| {
        source_ref(
            repository,
            generation,
            file,
            hash,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
    };
    let full = source(0, raw.len());
    fixture.document.files[0].path = "src/formals.ts".to_owned();
    fixture.document.files[0].language = "typescript".to_owned();
    fixture.document.files[0].content_hash = hash;
    fixture.document.files[0].evidence.source = Some(full.clone());
    let provenance = &mut fixture.document.provenance[0];
    provenance.language = "typescript".to_owned();
    provenance.tier = AnalysisTier::TierD;
    provenance.input_sources = vec![full.clone()];
    provenance.evidence_sources = vec![full];

    for (ordinal, name) in [(0u8, "f"), (1, "g")] {
        let start = text.find(&format!("function {name}")).unwrap();
        let end = start + text[start..].find('}').unwrap() + 1;
        let owner = fixture.add_entity(10 + ordinal * 2, name, file, EntityKind::Function, None);
        let parameter = fixture.add_entity(
            11 + ordinal * 2,
            "p",
            file,
            EntityKind::Parameter,
            Some(owner),
        );
        let name_start = start + "function ".len();
        let binder_start = name_start + 2;
        for (symbol, evidence) in [
            (owner, source(start, end)),
            (parameter, source(binder_start, binder_start + 1)),
        ] {
            let entity = fixture
                .document
                .entities
                .iter_mut()
                .find(|entity| entity.id == symbol)
                .unwrap();
            entity.language = "typescript".to_owned();
            entity.tier = AnalysisTier::TierD;
            entity.evidence.source = Some(evidence);
        }
        for (index, spelling, position, target, enclosing) in [
            (0, name, name_start, owner, None),
            (1, "p", binder_start, parameter, Some(owner)),
        ] {
            fixture.add_occurrence(
                30 + ordinal * 4 + index,
                spelling,
                file,
                OccurrenceRole::Definition,
                enclosing,
            );
            let definition = fixture.document.occurrences.last_mut().unwrap();
            definition.source = source(position, position + spelling.len());
            definition.evidence.source = Some(definition.source.clone());
            definition.target = OccurrenceTarget::Resolved { symbol: target };
            definition.syntax_kind = "typescript.identifier.definition".to_owned();
            definition.confidence = Confidence::new(900).unwrap();
        }
        let receiver_start = start + text[start..end].find("p.x").unwrap();
        fixture.add_occurrence(
            32 + ordinal * 4,
            "p",
            file,
            OccurrenceRole::Reference,
            Some(owner),
        );
        let receiver = fixture.document.occurrences.last_mut().unwrap();
        receiver.source = source(receiver_start, receiver_start + 1);
        receiver.evidence.source = Some(receiver.source.clone());
        receiver.target = OccurrenceTarget::Resolved { symbol: parameter };
        receiver.syntax_kind = "typescript.identifier.reference".to_owned();
        receiver.confidence = Confidence::new(900).unwrap();
        fixture.document.relations.push(RelationRecord {
            id: FactId::from_bytes([50 + ordinal; 20]),
            repository,
            generation,
            subject: RelationEndpoint::Occurrence(receiver.id),
            object: RelationEndpoint::Entity(parameter),
            predicate: RelationPredicate::RefersTo,
            provenance: fixture.provenance,
            confidence: receiver.confidence,
            evidence_kind: EvidenceKind::Derived,
            evidence: FactEvidence {
                source: Some(receiver.source.clone()),
                derivation: Vec::new(),
            },
        });
        fixture.add_occurrence(
            33 + ordinal * 4,
            "x",
            file,
            OccurrenceRole::Reference,
            Some(owner),
        );
        let member = fixture.document.occurrences.last_mut().unwrap();
        member.source = source(receiver_start + 2, receiver_start + 3);
        member.evidence.source = Some(member.source.clone());
        member.syntax_kind = "typescript.property_identifier.reference".to_owned();
        let gap_source = source(receiver_start, receiver_start + 3);
        let mut gap = rootlight_ir::SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            source: gap_source.clone(),
            domain: rootlight_ir::FactDomain::Relations,
            reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
            detail: "member-binding-context-unavailable".to_owned(),
            provenance: fixture.provenance,
            evidence: FactEvidence {
                source: Some(gap_source),
                derivation: Vec::new(),
            },
        };
        gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
        fixture.document.skipped_regions.push(gap);
    }
    fixture.validate();
    fixture
}

fn assert_preserved(before: &NormalizedIrDocument, after: &NormalizedIrDocument) {
    assert_eq!(before.entities, after.entities);
    let mut expected_gaps = before.skipped_regions.clone();
    let mut actual_gaps = after.skipped_regions.clone();
    expected_gaps.sort_by_key(|gap| gap.id);
    actual_gaps.sort_by_key(|gap| gap.id);
    assert_eq!(expected_gaps, actual_gaps);
    for site in before
        .occurrences
        .iter()
        .filter(|site| matches!(site.target, OccurrenceTarget::Resolved { .. }))
    {
        assert!(
            after.occurrences.contains(site),
            "exact receiver/Definition record changed"
        );
    }
    assert_eq!(after.relations, before.relations);
    assert_eq!(after.occurrences.len(), before.occurrences.len());
    for member in after
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "typescript.property_identifier.reference")
    {
        assert!(!matches!(member.target, OccurrenceTarget::Resolved { .. }));
    }
    validate_ir_document(after, &IrLimits::default(), &ExtensionSupport::default()).unwrap();
}

#[test]
fn native_formal_receiver_and_sibling_targets_survive_all_generic_apply_paths() {
    let fixture = fixture();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
    assert_eq!(
        batch.decisions.len(),
        2,
        "only unproved member names need generic lookup"
    );
    for output in [
        engine
            .apply(
                fixture.document.clone(),
                ResolverFactContext::new(fixture.content_hash),
                &cancellation,
            )
            .unwrap()
            .document,
        engine
            .apply_document(
                fixture.document.clone(),
                ResolverFactContext::new(fixture.content_hash),
                &cancellation,
            )
            .unwrap(),
        engine
            .apply_document_bounded(
                fixture.document.clone(),
                ResolverFactContext::new(fixture.content_hash),
                &cancellation,
            )
            .unwrap()
            .0,
    ] {
        assert_preserved(&fixture.document, &output);
    }
}

#[test]
fn exhausted_generic_work_does_not_downgrade_native_receivers_or_close_member_gaps() {
    let fixture = fixture();
    let engine = ResolutionEngine::new(
        ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, 1).unwrap(),
    );
    let (output, estimate) = engine
        .apply_document_bounded(
            fixture.document.clone(),
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(!estimate.fits());
    assert_preserved(&fixture.document, &output);
}
