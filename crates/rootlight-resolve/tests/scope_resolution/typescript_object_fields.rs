//! Source object members are declarations, not bare-name candidates.
//! Their presence must not change lookup work or displace a real lexical value.

use super::*;

fn fixture() -> (Fixture, SymbolId, FactId) {
    let mut fixture = Fixture::new();
    let value = fixture.add_entity(
        10,
        "value",
        fixture.primary_file,
        EntityKind::Variable,
        None,
    );
    let site = fixture.add_occurrence(
        20,
        "value",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    for file in &mut fixture.document.files {
        file.language = "typescript".to_owned();
    }
    fixture.document.provenance[0].language = "typescript".to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
    }
    fixture.document.occurrences[0].syntax_kind = "typescript.identifier.reference".to_owned();
    (fixture, value, site)
}

fn add_shape(fixture: &mut Fixture, synthetic: bool) -> SymbolId {
    let shape = fixture.add_entity(
        30,
        "<object-literal>",
        fixture.primary_file,
        EntityKind::Struct,
        None,
    );
    let entity = fixture.document.entities.last_mut().unwrap();
    entity.language = "typescript".to_owned();
    if synthetic {
        entity.flags.push(EntityFlag::Synthetic);
    }
    shape
}

#[test]
fn source_object_fields_do_not_increase_bare_name_work_or_displace_lexical_values() {
    let (mut fixture, value, site) = fixture();
    let cancellation = Cancellation::new();
    let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(1, 2).unwrap());
    let original = engine.resolve(&fixture.document, &cancellation).unwrap();
    let shape = add_shape(&mut fixture, true);
    for identity in 40..80 {
        fixture.add_entity(
            identity,
            "value",
            fixture.primary_file,
            EntityKind::Field,
            Some(shape),
        );
        fixture.document.entities.last_mut().unwrap().language = "typescript".to_owned();
    }
    fixture.validate();
    assert_eq!(
        engine
            .estimate_work(&fixture.document, &cancellation)
            .unwrap()
            .required,
        2
    );
    assert_eq!(
        engine.resolve(&fixture.document, &cancellation).unwrap(),
        original
    );
    assert!(matches!(original.decisions[0].outcome,
        ResolutionOutcome::Resolved { symbol, .. } if symbol == value));
    let applied = engine
        .apply(
            fixture.document,
            ResolverFactContext::new(content_hash(b"source-object-test")),
            &cancellation,
        )
        .unwrap();
    assert_eq!(applied.document.entities.len(), 42);
    assert!(applied.document.occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::Reference
            && occurrence.target == (OccurrenceTarget::Resolved { symbol: value })
    }));
    assert_eq!(applied.batch.decisions[0].occurrence, site);
}

#[test]
fn source_object_exclusion_requires_the_reserved_synthetic_shape() {
    let (mut fixture, _, _) = fixture();
    let shape = add_shape(&mut fixture, false);
    let field = fixture.add_entity(
        40,
        "value",
        fixture.primary_file,
        EntityKind::Field,
        Some(shape),
    );
    fixture.document.entities.last_mut().unwrap().language = "typescript".to_owned();
    fixture.validate();
    let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(8, 3).unwrap());
    let cancellation = Cancellation::new();
    assert_eq!(
        engine
            .estimate_work(&fixture.document, &cancellation)
            .unwrap()
            .required,
        3
    );
    let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
    assert!(
        batch.decisions[0]
            .explanation
            .candidates
            .iter()
            .any(|candidate| candidate.symbol == field)
    );
}

#[test]
fn native_object_name_definitions_cannot_donate_unproved_lexical_candidates() {
    for label in [
        "typescript.source_object_shorthand_field.definition",
        "typescript.source_object_computed_field.definition",
        "typescript.source_object_computed_literal_field.definition",
    ] {
        let (mut fixture, value, _) = fixture();
        let shape = add_shape(&mut fixture, false);
        let field = fixture.add_entity(
            40,
            "value",
            fixture.primary_file,
            EntityKind::Field,
            Some(shape),
        );
        fixture.document.entities.last_mut().unwrap().language = "typescript".to_owned();
        fixture.add_occurrence(
            41,
            "value",
            fixture.primary_file,
            OccurrenceRole::Definition,
            Some(shape),
        );
        let reference_source = fixture.document.occurrences[0].source.clone();
        fixture
            .document
            .entities
            .iter_mut()
            .find(|entity| entity.id == field)
            .unwrap()
            .evidence
            .source = Some(reference_source.clone());
        let definition = fixture.document.occurrences.last_mut().unwrap();
        definition.source = reference_source.clone();
        definition.evidence.source = Some(reference_source);
        definition.target = OccurrenceTarget::Resolved { symbol: field };
        definition.syntax_kind = label.to_owned();
        fixture.validate();

        let batch = ResolutionEngine::default()
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap();
        assert_eq!(batch.decisions.len(), 1);
        assert!(matches!(batch.decisions[0].outcome,
            ResolutionOutcome::Resolved { symbol, .. } if symbol == value));
        assert!(
            !batch.decisions[0]
                .explanation
                .candidates
                .iter()
                .any(|candidate| candidate.symbol == field)
        );
    }
}

#[test]
fn javascript_source_objects_never_increase_scoped_or_generic_name_candidates() {
    for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
        let (mut fixture, value, _) = fixture();
        for file in &mut fixture.document.files {
            file.language = "javascript".to_owned();
        }
        fixture.document.provenance[0].language = "javascript".to_owned();
        for entity in &mut fixture.document.entities {
            entity.language = "javascript".to_owned();
        }
        fixture.document.occurrences[0].syntax_kind = "javascript.identifier.reference".to_owned();
        fixture.document.occurrences[0].role = role;
        let shape = add_shape(&mut fixture, true);
        fixture.document.entities.last_mut().unwrap().language = "javascript".to_owned();
        if role == OccurrenceRole::Reference {
            fixture.document.occurrences[0].enclosing = Some(shape);
        }
        fixture.validate();
        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
        let original_work = engine
            .estimate_work(&fixture.document, &cancellation)
            .unwrap()
            .required;
        let original = engine.resolve(&fixture.document, &cancellation).unwrap();
        for identity in 40..80 {
            fixture.add_entity(
                identity,
                "value",
                fixture.primary_file,
                EntityKind::Field,
                Some(shape),
            );
            fixture.document.entities.last_mut().unwrap().language = "javascript".to_owned();
        }
        fixture.validate();
        assert_eq!(
            engine
                .estimate_work(&fixture.document, &cancellation)
                .unwrap()
                .required,
            original_work
        );
        assert_eq!(
            engine.resolve(&fixture.document, &cancellation).unwrap(),
            original
        );
        assert!(
            matches!(original.decisions[0].outcome, ResolutionOutcome::Resolved { symbol, .. } if symbol == value)
        );
    }
}

#[test]
fn javascript_source_object_fence_preserves_ordinary_fields() {
    let (mut fixture, _, _) = fixture();
    for file in &mut fixture.document.files {
        file.language = "javascript".to_owned();
    }
    fixture.document.provenance[0].language = "javascript".to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = "javascript".to_owned();
    }
    fixture.document.occurrences[0].syntax_kind = "javascript.identifier.reference".to_owned();
    fixture.document.occurrences[0].role = OccurrenceRole::Read;
    let shape = add_shape(&mut fixture, false);
    fixture.document.entities.last_mut().unwrap().language = "javascript".to_owned();
    let field = fixture.add_entity(
        40,
        "value",
        fixture.primary_file,
        EntityKind::Field,
        Some(shape),
    );
    fixture.document.entities.last_mut().unwrap().language = "javascript".to_owned();
    fixture.validate();
    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert!(
        batch.decisions[0]
            .explanation
            .candidates
            .iter()
            .any(|candidate| candidate.symbol == field)
    );
}
