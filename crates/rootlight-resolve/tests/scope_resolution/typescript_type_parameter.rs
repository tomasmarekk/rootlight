//! Native generic type availability survives language-neutral resolution.

use super::*;

const AVAILABLE: &str = "typescript.type_parameter.type_use.reference";
const UNAVAILABLE: &str = "typescript.type_parameter.unavailable_type_use.reference";
const TEXT: &str = "type Box<A>={value:A};type A={};let outside:A;A;A();";

fn parameter_fixture(
    syntax: &str,
    role: OccurrenceRole,
    competing_alias: bool,
) -> (Fixture, SymbolId) {
    let mut fixture = Fixture::new();
    let raw = format!("{TEXT:<64}");
    assert_eq!(raw.len(), usize::try_from(SOURCE_BYTES).unwrap());
    fixture.content_hash = content_hash(raw.as_bytes());
    let module = fixture.add_entity(9, "module", fixture.primary_file, EntityKind::Module, None);
    let owner = fixture.add_entity(
        8,
        "Box",
        fixture.primary_file,
        EntityKind::TypeAlias,
        Some(module),
    );
    let parameter = fixture.add_entity(
        10,
        "A",
        fixture.primary_file,
        EntityKind::TypeParameter,
        Some(owner),
    );
    let alias = competing_alias.then(|| {
        fixture.add_entity(
            11,
            "A",
            fixture.primary_file,
            EntityKind::TypeAlias,
            Some(module),
        )
    });
    let site = fixture.add_occurrence(
        20,
        "A",
        fixture.primary_file,
        role,
        Some(
            if role == OccurrenceRole::TypeUse && syntax != UNAVAILABLE {
                owner
            } else {
                module
            },
        ),
    );
    fixture.add_occurrence(
        21,
        "A",
        fixture.primary_file,
        OccurrenceRole::Definition,
        Some(owner),
    );
    fixture.add_occurrence(
        22,
        "Box",
        fixture.primary_file,
        OccurrenceRole::Definition,
        Some(module),
    );
    if alias.is_some() {
        fixture.add_occurrence(
            23,
            "A",
            fixture.primary_file,
            OccurrenceRole::Definition,
            Some(module),
        );
    }
    let (repository, generation, file, hash) = (
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
    );
    let source = |start, end| {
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
    let record = &mut fixture.document.files[0];
    record.path = "src/generic.ts".to_owned();
    record.language = "typescript".to_owned();
    record.content_hash = hash;
    record.evidence.source = Some(full.clone());
    let provenance = &mut fixture.document.provenance[0];
    provenance.language = "typescript".to_owned();
    provenance.tier = AnalysisTier::TierD;
    provenance.input_sources = vec![full.clone()];
    provenance.evidence_sources = vec![full];
    let parameter_start = TEXT.find("<A>").unwrap() + 1;
    let owner_end = TEXT.find(';').unwrap() + 1;
    let alias_start = TEXT.find("type A={};").unwrap();
    let alias_end = alias_start + "type A={};".len();
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
        entity.tier = AnalysisTier::TierD;
        let span = if entity.id == parameter {
            (parameter_start, parameter_start + 1)
        } else if entity.id == owner {
            (0, owner_end)
        } else if Some(entity.id) == alias {
            (alias_start, alias_end)
        } else {
            (0, raw.len())
        };
        entity.evidence.source = Some(source(span.0, span.1));
    }
    for occurrence in &mut fixture.document.occurrences {
        if occurrence.id == site {
            let start = match role {
                OccurrenceRole::TypeUse if syntax == UNAVAILABLE => {
                    TEXT.find("outside:A").unwrap() + "outside:".len()
                }
                OccurrenceRole::TypeUse => TEXT.find("value:A").unwrap() + "value:".len(),
                OccurrenceRole::Reference => TEXT.find(";A;").unwrap() + 1,
                OccurrenceRole::CallSite => TEXT.rfind("A()").unwrap(),
                _ => panic!("only authored generic uses"),
            };
            occurrence.source = source(start, start + 1);
            occurrence.evidence.source = Some(occurrence.source.clone());
            occurrence.syntax_kind = syntax.to_owned();
        } else {
            let (target, name, declaration) = if occurrence.id == FactId::from_bytes([21; 20]) {
                (
                    parameter,
                    (parameter_start, parameter_start + 1),
                    (parameter_start, parameter_start + 1),
                )
            } else if occurrence.id == FactId::from_bytes([22; 20]) {
                (owner, (5, 8), (0, owner_end))
            } else {
                (
                    alias.unwrap(),
                    (alias_start + 5, alias_start + 6),
                    (alias_start, alias_end),
                )
            };
            occurrence.source = source(name.0, name.1);
            occurrence.evidence.source = Some(source(declaration.0, declaration.1));
            occurrence.syntax_kind = "typescript.type_identifier.definition".to_owned();
            occurrence.target = OccurrenceTarget::Resolved { symbol: target };
        }
    }
    fixture.validate();
    (fixture, parameter)
}

fn selected<'a>(
    document: &'a NormalizedIrDocument,
    original: &OccurrenceRecord,
) -> &'a OccurrenceRecord {
    let occurrences = document
        .occurrences
        .iter()
        .filter(|site| site.role == original.role && site.source == original.source)
        .collect::<Vec<_>>();
    assert_eq!(occurrences.len(), 1);
    occurrences[0]
}

fn assert_all_paths_preserve(fixture: &Fixture, original: &OccurrenceRecord) {
    fixture.validate();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let context = ResolverFactContext::new(fixture.content_hash);
    let applied = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap();
    assert!(
        applied
            .batch
            .decisions
            .iter()
            .all(|decision| decision.occurrence != original.id)
    );
    let streamed = engine
        .apply_document(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let (bounded, estimate) = engine
        .apply_document_bounded(fixture.document.clone(), context, &cancellation)
        .unwrap();
    assert!(estimate.fits());
    assert_eq!(applied.document, streamed);
    assert_eq!(streamed, bounded);
    assert_eq!(
        selected(&bounded, original),
        original,
        "producer identity, target, confidence, source and derivation survive every application path"
    );
}

fn assert_exhausted_admission_preserves(mut fixture: Fixture, original: &OccurrenceRecord) {
    let module = fixture
        .document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .unwrap()
        .id;
    fixture.add_occurrence(
        30,
        "A",
        fixture.primary_file,
        OccurrenceRole::Reference,
        Some(module),
    );
    let start = TEXT.find(";A;").unwrap() + 1;
    let work = fixture.document.occurrences.last_mut().unwrap();
    work.syntax_kind = "typescript.identifier.reference".to_owned();
    work.source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        u64::try_from(start).unwrap(),
        u64::try_from(start + 1).unwrap(),
    );
    work.evidence.source = Some(work.source.clone());
    fixture.validate();
    assert_all_paths_preserve(&fixture, original);
    let engine = ResolutionEngine::new(
        ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, 1).unwrap(),
    );
    let (document, estimate) = engine
        .apply_document_bounded(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(
        !estimate.fits(),
        "unrelated generic work exhausts admission"
    );
    assert_eq!(selected(&document, original), original);
}

#[test]
fn producer_generic_parameter_candidates_survive_every_application_path() {
    let (mut fixture, parameter) = parameter_fixture(AVAILABLE, OccurrenceRole::TypeUse, true);
    let site = &mut fixture.document.occurrences[0];
    site.target = OccurrenceTarget::Candidates {
        symbols: vec![parameter],
        total_count: 1,
        completeness: CoverageStatus::Complete,
    };
    site.confidence = Confidence::new(399).unwrap();
    site.evidence.derivation = vec![FactRef::Entity(parameter)];
    let original = site.clone();
    fixture.validate();
    assert_eq!(
        ResolutionEngine::default()
            .estimate_work(&fixture.document, &Cancellation::new())
            .unwrap()
            .required,
        0
    );
    assert!(
        ResolutionEngine::default()
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap()
            .decisions
            .is_empty()
    );
    assert_all_paths_preserve(&fixture, &original);
    assert_exhausted_admission_preserves(fixture, &original);
}

#[test]
fn producer_generic_parameter_refusals_cannot_borrow_a_root_alias() {
    let (mut fixture, _) = parameter_fixture(UNAVAILABLE, OccurrenceRole::TypeUse, true);
    fixture.document.occurrences[0].confidence = Confidence::new(0).unwrap();
    let original = fixture.document.occurrences[0].clone();
    assert!(matches!(
        original.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    fixture.validate();
    assert_eq!(
        ResolutionEngine::default()
            .estimate_work(&fixture.document, &Cancellation::new())
            .unwrap()
            .required,
        0
    );
    assert!(
        ResolutionEngine::default()
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap()
            .decisions
            .is_empty()
    );
    assert_all_paths_preserve(&fixture, &original);
    assert_exhausted_admission_preserves(fixture, &original);
}

#[test]
fn generic_parameter_spelling_and_near_labels_require_native_proof() {
    for syntax in [
        "typescript.type_identifier.reference",
        "typescript.type_parameter.type_use.reference.near",
        "typescript.type_parameter.unavailable_type_use.reference.near",
    ] {
        let (fixture, parameter) = parameter_fixture(syntax, OccurrenceRole::TypeUse, false);
        let batch = ResolutionEngine::default()
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap();
        assert_eq!(
            batch.decisions.len(),
            1,
            "only the exact producer label bypasses scoring"
        );
        let decision = &batch.decisions[0];
        assert!(matches!(
            decision.outcome,
            ResolutionOutcome::Unresolved { .. }
        ));
        assert!(decision.explanation.candidates.is_empty());
        assert_eq!(decision.explanation.rejected_candidates.len(), 1);
        assert_eq!(
            decision.explanation.rejected_candidates[0].symbol,
            parameter
        );
        assert_eq!(
            decision.explanation.rejected_candidates[0].reason,
            RejectionReason::MissingLexicalEvidence
        );
    }
    for syntax in [AVAILABLE, UNAVAILABLE] {
        for role in [OccurrenceRole::Reference, OccurrenceRole::CallSite] {
            let (fixture, _) = parameter_fixture(syntax, role, true);
            assert_eq!(
                ResolutionEngine::default()
                    .resolve(&fixture.document, &Cancellation::new())
                    .unwrap()
                    .decisions
                    .len(),
                1,
                "the producer label is specific to the TypeUse role"
            );
        }
    }
    let (mut fixture, parameter) = parameter_fixture(
        "typescript.type_identifier.reference",
        OccurrenceRole::TypeUse,
        true,
    );
    fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: parameter };
    let original = fixture.document.occurrences[0].clone();
    assert_all_paths_preserve(&fixture, &original);
}
