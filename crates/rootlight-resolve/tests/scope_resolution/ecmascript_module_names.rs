//! Source-owned ECMAScript module names survive language-neutral application.
//! Explicit import/export fields retain their producer's target set or refusal,
//! even when unrelated declarations share the written public name.

use super::*;

fn fixture(language: &str, syntax: &str, role: OccurrenceRole) -> (Fixture, Vec<SymbolId>) {
    let mut fixture = Fixture::new();
    let extension = if language == "typescript" { "ts" } else { "js" };
    let importer = "import { route as invoke } from './origin';\nexport { route };\n";
    let origin = if language == "typescript" {
        "export function route(x: number): number;\nexport function route(x: string): string;\nexport function route(x: any): any { return x; }\n"
    } else {
        "export function route(x) { return x; }\nexport function route(x) { return x; }\nexport function route(x) { return x; }\n"
    };
    let distractor = "function route() {}\nimport { other as route } from './missing';\n";
    let origin_file = fixture.add_file(2, &format!("src/origin.{extension}"));
    let distractor_file = fixture.add_file(3, &format!("src/unrelated.{extension}"));
    fixture.document.files[0].path = format!("src/client.{extension}");
    for (file, text) in [
        (fixture.primary_file, importer),
        (origin_file, origin),
        (distractor_file, distractor),
    ] {
        let full = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            content_hash(text.as_bytes()),
            0,
            u64::try_from(text.len()).unwrap(),
        );
        let record = fixture
            .document
            .files
            .iter_mut()
            .find(|row| row.id == file)
            .unwrap();
        record.language = language.into();
        record.content_hash = full.content_hash();
        record.byte_length = full.span().end_byte();
        record.evidence.source = Some(full);
    }
    fixture.content_hash = content_hash(importer.as_bytes());
    let producer = &mut fixture.document.provenance[0];
    producer.language = language.into();
    producer.tier = AnalysisTier::TierD;
    producer.input_sources = fixture
        .document
        .files
        .iter()
        .map(|row| row.evidence.source.clone().unwrap())
        .collect();
    producer.evidence_sources = producer.input_sources.clone();

    let mut targets = Vec::new();
    for (ordinal, (start, line)) in origin.match_indices("export function").enumerate() {
        let symbol = fixture.add_entity(
            u8::try_from(10 + ordinal).unwrap(),
            "route",
            origin_file,
            EntityKind::Function,
            None,
        );
        let end = origin[start..].find('\n').unwrap() + start;
        let entity = fixture.document.entities.last_mut().unwrap();
        entity.language = language.into();
        entity.evidence.source = Some(source_ref(
            fixture.document.repository,
            fixture.document.generation,
            origin_file,
            content_hash(origin.as_bytes()),
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        ));
        assert_eq!(line, "export function");
        targets.push(symbol);
    }
    assert_eq!(targets.len(), 3);
    for (identity, kind, start, end) in [
        (20, EntityKind::Function, 0, 19),
        (21, EntityKind::Import, 20, distractor.len() - 1),
    ] {
        fixture.add_entity(identity, "route", distractor_file, kind, None);
        let entity = fixture.document.entities.last_mut().unwrap();
        entity.language = language.into();
        entity.evidence.source = Some(source_ref(
            fixture.document.repository,
            fixture.document.generation,
            distractor_file,
            content_hash(distractor.as_bytes()),
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        ));
    }
    fixture.add_occurrence(30, "route", fixture.primary_file, role, None);
    let occurrence = fixture.document.occurrences.last_mut().unwrap();
    let start = if syntax.contains(".export_") {
        importer.rfind("route").unwrap()
    } else {
        importer.find("route").unwrap()
    };
    occurrence.source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        u64::try_from(start).unwrap(),
        u64::try_from(start + "route".len()).unwrap(),
    );
    occurrence.evidence.source = Some(occurrence.source.clone());
    occurrence.syntax_kind = syntax.into();
    fixture.validate();
    (fixture, targets)
}

fn assert_preserved(fixture: Fixture) {
    let original = fixture.document.occurrences[0].clone();
    fixture.validate();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let context = ResolverFactContext::new(fixture.content_hash);
    let estimate = engine
        .estimate_work(&fixture.document, &cancellation)
        .unwrap();
    let applied = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap();
    assert_eq!(
        applied.document.occurrences.as_slice(),
        std::slice::from_ref(&original),
        "the producer's source-owned target set and provenance must survive application"
    );
    assert!(applied.batch.decisions.is_empty());
    assert_eq!(
        estimate.required, 0,
        "{} {:?}",
        original.syntax_kind, original.role
    );
    let streamed = engine
        .apply_document(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let (bounded, bounded_estimate) = engine
        .apply_document_bounded(fixture.document, context, &cancellation)
        .unwrap();
    assert_eq!(bounded_estimate, estimate);
    assert_eq!(applied.document, streamed);
    assert_eq!(streamed, bounded);
    assert_eq!(bounded.occurrences, [original]);
    assert!(bounded.relations.is_empty());
}

#[test]
fn explicit_module_names_preserve_source_owned_targets_and_refusals() {
    for language in ["typescript", "javascript"] {
        for field in ["import_name", "export_name", "export_local"] {
            let syntax = format!("{language}.{field}.reference");
            for role in [OccurrenceRole::Reference, OccurrenceRole::ImportUse] {
                for state in [2, 3, 0, 1] {
                    let (mut fixture, targets) = fixture(language, &syntax, role);
                    let occurrence = &mut fixture.document.occurrences[0];
                    match state {
                        0 => {}
                        1 => occurrence.target = OccurrenceTarget::Resolved { symbol: targets[0] },
                        2 | 3 => {
                            occurrence.target = OccurrenceTarget::Candidates {
                                symbols: targets.clone(),
                                total_count: if state == 2 { 3 } else { 5 },
                                completeness: if state == 2 {
                                    CoverageStatus::Complete
                                } else {
                                    CoverageStatus::Bounded
                                },
                            }
                        }
                        _ => unreachable!(),
                    }
                    if state != 0 {
                        occurrence.confidence = Confidence::new(399).unwrap();
                        occurrence.evidence.derivation =
                            targets.into_iter().map(FactRef::Entity).collect();
                    }
                    assert_preserved(fixture);
                }
            }
        }
    }
}

#[test]
fn exhausted_generic_admission_preserves_module_name_candidates() {
    let (mut fixture, targets) = fixture(
        "typescript",
        "typescript.import_name.reference",
        OccurrenceRole::Reference,
    );
    let site = &mut fixture.document.occurrences[0];
    site.target = OccurrenceTarget::Candidates {
        symbols: targets,
        total_count: 3,
        completeness: CoverageStatus::Complete,
    };
    site.confidence = Confidence::new(399).unwrap();
    let original = site.clone();
    fixture.add_occurrence(
        31,
        "route",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.document.occurrences[1].syntax_kind = "typescript.identifier.reference".into();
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
    assert!(!estimate.fits());
    assert_eq!(
        document
            .occurrences
            .iter()
            .find(|site| site.id == original.id),
        Some(&original)
    );
}

#[test]
fn module_name_reservation_requires_exact_labels_and_roles() {
    for language in ["typescript", "javascript"] {
        for field in ["import_name", "export_name", "export_local"] {
            for (syntax, role) in [
                (
                    format!("{language}.{field}.reference.near"),
                    OccurrenceRole::Reference,
                ),
                (
                    format!("{language}.{field}.reference"),
                    OccurrenceRole::CallSite,
                ),
            ] {
                let (fixture, _) = fixture(language, &syntax, role);
                let batch = ResolutionEngine::default()
                    .resolve(&fixture.document, &Cancellation::new())
                    .unwrap();
                assert_eq!(batch.decisions.len(), 1, "{syntax} {role:?}");
                assert!(
                    batch.decisions[0]
                        .explanation
                        .candidates
                        .iter()
                        .any(|candidate| candidate.symbol == SymbolId::from_bytes([20; 20]))
                );
            }
        }
    }
}
