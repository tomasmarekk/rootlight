//! Type-annotation Field names require producer-owned lexical evidence.
//! Generic spelling cannot expose type-only members as bare runtime bindings;
//! existing qualified gaps and producer-resolved targets retain their contracts.

use super::*;

const INNER_FIELD: &str = "typescript.interface_field.property_identifier.definition";
const CLASS_FIELD: &str = "typescript.class_field.property_identifier.definition";
const ALIAS_FIELD: &str = "typescript.alias_field.property_identifier.definition";
const VARIABLE_FIELD: &str = "typescript.variable_field.property_identifier.definition";
const FUNCTION_RETURN_FIELD: &str =
    "typescript.function_return_field.property_identifier.definition";
const PARAMETER_FIELD: &str = "typescript.parameter_field.property_identifier.definition";
const FIELD_MARKERS: [&str; 6] = [
    INNER_FIELD,
    CLASS_FIELD,
    ALIAS_FIELD,
    VARIABLE_FIELD,
    FUNCTION_RETURN_FIELD,
    PARAMETER_FIELD,
];
const FUNCTION_RETURN_TEXT: &str = "function A():{Set:string}{throw 0}; Set; type T=Set; Set();";
const VARIABLE_TEXT: &str = "let A:{Set:string}; Set; type T=Set; Set();";
const ALIAS_TEXT: &str = "type A={box:{Set:string}}; Set; type T=Set; Set();";
const CLASS_TEXT: &str = "class A{box!:{Set:string}}; Set; type T=Set; Set();";
const TEXT: &str = "interface A{box:{Set:string}}; Set; type T=Set; Set();";

fn field_fixture(marker: &str, role: OccurrenceRole, cross_file: bool) -> Fixture {
    if marker == PARAMETER_FIELD {
        return parameter_field_fixture(role, cross_file);
    }
    let mut fixture = Fixture::new();
    let variable_owner = marker == VARIABLE_FIELD;
    let function_owner = marker == FUNCTION_RETURN_FIELD;
    let direct_owner = variable_owner || function_owner;
    let text = if function_owner {
        FUNCTION_RETURN_TEXT
    } else if variable_owner {
        VARIABLE_TEXT
    } else if marker == ALIAS_FIELD {
        ALIAS_TEXT
    } else if marker == CLASS_FIELD {
        CLASS_TEXT
    } else {
        TEXT
    };
    let raw = format!("{text:<64}");
    assert_eq!(raw.len(), usize::try_from(SOURCE_BYTES).unwrap());
    fixture.content_hash = content_hash(raw.as_bytes());
    let module = fixture.add_entity(9, "module", fixture.primary_file, EntityKind::Module, None);
    let field = fixture.add_entity(
        10,
        "Set",
        fixture.primary_file,
        EntityKind::Field,
        Some(module),
    );
    let alias = fixture.add_entity(
        12,
        "A",
        fixture.primary_file,
        if function_owner {
            EntityKind::Function
        } else if variable_owner {
            EntityKind::Variable
        } else if marker == ALIAS_FIELD {
            EntityKind::TypeAlias
        } else if marker == CLASS_FIELD {
            EntityKind::Class
        } else {
            EntityKind::Interface
        },
        Some(module),
    );
    let outer = if direct_owner {
        alias
    } else {
        fixture.add_entity(
            13,
            "box",
            fixture.primary_file,
            EntityKind::Field,
            Some(alias),
        )
    };
    fixture.document.entities[1].container = Some(ContainerRef::Entity(outer));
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
        Some(outer),
    );
    let owner_definition = direct_owner.then(|| {
        fixture.add_occurrence(
            22,
            "A",
            fixture.primary_file,
            OccurrenceRole::Definition,
            Some(module),
        )
    });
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
    let member_start = text.find("Set:string").unwrap();
    let member_end = member_start + "Set:string".len();
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
        entity.tier = AnalysisTier::TierD;
        entity.evidence.source = Some(if entity.id == field {
            full_source(fixture.primary_file, member_start, member_end)
        } else if entity.id == alias {
            if function_owner {
                full_source(fixture.primary_file, 0, text.find("};").unwrap() + 1)
            } else if variable_owner {
                full_source(
                    fixture.primary_file,
                    text.find("A:").unwrap(),
                    text.find(';').unwrap(),
                )
            } else {
                full_source(fixture.primary_file, 0, text.find("};").unwrap() + 2)
            }
        } else if entity.id == outer {
            let start = text.find("box").unwrap();
            let text = if marker == CLASS_FIELD {
                "box!:{Set:string}"
            } else {
                "box:{Set:string}"
            };
            full_source(fixture.primary_file, start, start + text.len())
        } else {
            full_source(fixture.primary_file, 0, raw.len())
        });
    }
    for site in &mut fixture.document.occurrences {
        if Some(site.id) == owner_definition {
            let (start, full_start, full_end) = if function_owner {
                (text.find("A(").unwrap(), 0, text.find("};").unwrap() + 1)
            } else {
                let start = text.find("A:").unwrap();
                (start, start, text.find(';').unwrap())
            };
            site.source = full_source(site.file, start, start + 1);
            site.evidence.source = Some(full_source(site.file, full_start, full_end));
            site.syntax_kind = "typescript.identifier.definition".to_owned();
            site.target = OccurrenceTarget::Resolved { symbol: alias };
            continue;
        }
        let start = if site.id != reference {
            member_start
        } else {
            match role {
                OccurrenceRole::Reference => text.find("; Set;").unwrap() + 2,
                OccurrenceRole::TypeUse => text.find("T=Set").unwrap() + 2,
                OccurrenceRole::CallSite => text.rfind("Set").unwrap(),
                _ => panic!("only authored property-name uses"),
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
            site.target = OccurrenceTarget::Resolved { symbol: field };
            site.evidence.source =
                Some(full_source(fixture.primary_file, member_start, member_end));
        }
    }
    if direct_owner {
        fixture.document.relations.push(RelationRecord {
            id: FactId::from_bytes([32; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            subject: RelationEndpoint::Entity(alias),
            object: RelationEndpoint::Entity(field),
            predicate: RelationPredicate::Contains,
            provenance: fixture.provenance,
            confidence: Confidence::new(399).unwrap(),
            evidence_kind: EvidenceKind::Syntax,
            evidence: FactEvidence {
                source: Some(full_source(fixture.primary_file, member_start, member_end)),
                derivation: Vec::new(),
            },
        });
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
fn nested_field_names_require_producer_owned_targets() {
    for marker in FIELD_MARKERS {
        check_nested_field_names_require_producer_owned_targets(marker);
    }
}

fn check_nested_field_names_require_producer_owned_targets(marker: &str) {
    for role in [
        OccurrenceRole::Reference,
        OccurrenceRole::TypeUse,
        OccurrenceRole::CallSite,
    ] {
        for cross_file in [false, true] {
            for preexisting_candidate in [false, true] {
                let mut fixture = field_fixture(marker, role, cross_file);
                let field = fixture.document.entities[1].id;
                if preexisting_candidate {
                    fixture.document.occurrences[0].target = OccurrenceTarget::Candidates {
                        symbols: vec![field],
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
                assert_eq!(decision.explanation.rejected_candidates[0].symbol, field);
                assert_eq!(
                    decision.explanation.rejected_candidates[0].reason,
                    if matches!(role, OccurrenceRole::CallSite | OccurrenceRole::TypeUse) {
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
}

#[test]
fn stored_nested_field_candidates_are_retracted_before_bounded_admission() {
    for marker in FIELD_MARKERS {
        check_stored_nested_field_candidates_are_retracted_before_bounded_admission(marker);
    }
}

fn check_stored_nested_field_candidates_are_retracted_before_bounded_admission(marker: &str) {
    for completeness in [CoverageStatus::Complete, CoverageStatus::Bounded] {
        let mut fixture = field_fixture(marker, OccurrenceRole::Reference, false);
        let marked = fixture.document.entities[1].id;
        let ordinary_file = fixture.add_file(2, "src/ordinary.ts");
        let raw = format!("{:<64}", "interface Ordinary {Set:string};");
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
        let ordinary = fixture.add_entity(11, "Set", ordinary_file, EntityKind::Field, None);
        let entity = fixture.document.entities.last_mut().unwrap();
        entity.language = "typescript".to_owned();
        entity.tier = AnalysisTier::TierD;
        entity.evidence.source = Some(source_ref(
            fixture.document.repository,
            fixture.document.generation,
            ordinary_file,
            hash,
            20,
            30,
        ));
        let site = &mut fixture.document.occurrences[0];
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![marked, ordinary],
            total_count: if completeness == CoverageStatus::Complete {
                2
            } else {
                3
            },
            completeness,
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
                total_count: if completeness == CoverageStatus::Complete {
                    1
                } else {
                    2
                },
                completeness
            }
        );
        assert!(
            !bounded
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.object == RelationEndpoint::Entity(marked))
        );
        if matches!(marker, VARIABLE_FIELD | FUNCTION_RETURN_FIELD) {
            let owner = bounded
                .entities
                .iter()
                .find(|entity| entity.canonical_name == "A")
                .unwrap();
            assert_eq!(
                owner.kind,
                if marker == FUNCTION_RETURN_FIELD {
                    EntityKind::Function
                } else {
                    EntityKind::Variable
                }
            );
            let ownership = bounded
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(owner.id)
                        && edge.object == RelationEndpoint::Entity(marked)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                ownership.len(),
                1,
                "candidate retraction retains the actual direct owner"
            );
        }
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
}

#[test]
fn nested_field_fence_preserves_legacy_and_producer_owned_targets() {
    for marker in FIELD_MARKERS {
        check_nested_field_fence_preserves_legacy_and_producer_owned_targets(marker);
    }
}

fn check_nested_field_fence_preserves_legacy_and_producer_owned_targets(marker: &str) {
    for role in [
        OccurrenceRole::Reference,
        OccurrenceRole::TypeUse,
        OccurrenceRole::CallSite,
    ] {
        let fixture = field_fixture("typescript.property_identifier.definition", role, false);
        let field = fixture.document.entities[1].id;
        let batch = ResolutionEngine::default()
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap();
        assert_eq!(batch.decisions.len(), 1);
        if role == OccurrenceRole::Reference {
            assert!(matches!(&batch.decisions[0].outcome,
                ResolutionOutcome::Candidates { symbols, total_count: 1, completeness: CoverageStatus::Complete, .. }
                    if symbols == &[field]));
            assert!(
                batch.decisions[0]
                    .explanation
                    .rejected_candidates
                    .is_empty()
            );
        } else {
            assert!(matches!(
                batch.decisions[0].outcome,
                ResolutionOutcome::Unresolved { .. }
            ));
            assert_eq!(batch.decisions[0].explanation.rejected_candidates.len(), 1);
            assert_eq!(
                batch.decisions[0].explanation.rejected_candidates[0].symbol,
                field
            );
            assert_eq!(
                batch.decisions[0].explanation.rejected_candidates[0].reason,
                RejectionReason::TargetKindMismatch
            );
        }
        let mut fixture = field_fixture(marker, role, false);
        let field = fixture.document.entities[1].id;
        fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: field };
        fixture.validate();
        let source = fixture.document.occurrences[0].source.clone();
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
        let full = engine
            .apply(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let streamed = engine
            .apply_document(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let (bounded, estimate) = engine
            .apply_document_bounded(fixture.document, context, &cancellation)
            .unwrap();
        assert_eq!(estimate.required, 0);
        assert_eq!(full.document, streamed);
        assert_eq!(streamed, bounded);
        assert_eq!(
            selected_occurrence(&bounded, role, &source).target,
            OccurrenceTarget::Resolved { symbol: field }
        );
    }
    for label in [
        "typescript.member_name.reference",
        "typescript.type_member_name.reference",
        "typescript.type_namespace_member.reference",
        "typescript.type_query_member_name.reference",
    ] {
        let mut fixture = field_fixture(marker, OccurrenceRole::Reference, false);
        let field = fixture.document.entities[1].id;
        let target = OccurrenceTarget::Candidates {
            symbols: vec![field],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        fixture.document.occurrences[0].syntax_kind = label.to_owned();
        fixture.document.occurrences[0].target = target.clone();
        fixture.validate();
        let source = fixture.document.occurrences[0].source.clone();
        let context = ResolverFactContext::new(fixture.content_hash);
        let cancellation = Cancellation::new();
        let engine = ResolutionEngine::default();
        assert!(
            engine
                .resolve(&fixture.document, &cancellation)
                .unwrap()
                .decisions
                .is_empty()
        );
        let full = engine
            .apply(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let streamed = engine
            .apply_document(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let (bounded, estimate) = engine
            .apply_document_bounded(fixture.document, context, &cancellation)
            .unwrap();
        assert_eq!(estimate.required, 0);
        assert_eq!(full.document, streamed);
        assert_eq!(streamed, bounded);
        assert_eq!(
            selected_occurrence(&bounded, OccurrenceRole::Reference, &source).target,
            target
        );
    }
}

#[test]
fn nested_field_marker_requires_exact_role_language_and_entity_kind() {
    for marker in FIELD_MARKERS {
        check_nested_field_marker_requires_exact_role_language_and_entity_kind(marker);
    }
}

fn check_nested_field_marker_requires_exact_role_language_and_entity_kind(marker: &str) {
    for guard in ["near-label", "wrong-role", "wrong-language", "wrong-kind"] {
        let mut fixture = field_fixture(marker, OccurrenceRole::Reference, false);
        let field = fixture.document.entities[1].id;
        match guard {
            "near-label" => fixture.document.occurrences[1]
                .syntax_kind
                .push_str(".extra"),
            "wrong-role" => fixture.document.occurrences[1].role = OccurrenceRole::Declaration,
            "wrong-language" => {
                for entity in &mut fixture.document.entities {
                    entity.language = "javascript".to_owned();
                }
                for file in &mut fixture.document.files {
                    file.language = "javascript".to_owned();
                }
                for provenance in &mut fixture.document.provenance {
                    provenance.language = "javascript".to_owned();
                }
            }
            "wrong-kind" => fixture.document.entities[1].kind = EntityKind::Variable,
            _ => unreachable!(),
        }
        fixture.document.occurrences[0].target = OccurrenceTarget::Candidates {
            symbols: vec![field],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        fixture.validate();
        let source = fixture.document.occurrences[0].source.clone();
        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
        let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
        assert_eq!(batch.decisions.len(), 1, "{guard}");
        assert!(
            matches!(&batch.decisions[0].outcome,
            ResolutionOutcome::Candidates { symbols, total_count: 1, completeness: CoverageStatus::Complete, .. }
                if symbols == &[field]),
            "{guard}"
        );
        let (bounded, estimate) = ResolutionEngine::new(
            ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, 1).unwrap(),
        )
        .apply_document_bounded(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &cancellation,
        )
        .unwrap();
        assert!(!estimate.fits(), "{guard}");
        assert_eq!(
            selected_occurrence(&bounded, OccurrenceRole::Reference, &source).target,
            OccurrenceTarget::Candidates {
                symbols: vec![field],
                total_count: 1,
                completeness: CoverageStatus::Complete
            },
            "{guard}"
        );
    }
}

#[test]
fn function_return_fields_preserve_calls_and_local_bindings() {
    const SOURCE: &str = "function A():{Set:string}{let Set;throw Set}; A();";
    let mut fixture = field_fixture(FUNCTION_RETURN_FIELD, OccurrenceRole::Reference, false);
    let raw = format!("{SOURCE:<64}");
    assert_eq!(raw.len(), usize::try_from(SOURCE_BYTES).unwrap());
    fixture.content_hash = content_hash(raw.as_bytes());
    let file = fixture.primary_file;
    let module = fixture.document.entities[0].id;
    let field = fixture.document.entities[1].id;
    let function = fixture.document.entities[2].id;
    let repository = fixture.document.repository;
    let generation = fixture.document.generation;
    let hash = fixture.content_hash;
    let full_source = |start, end| {
        source_ref(
            repository,
            generation,
            file,
            hash,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
    };
    let member = SOURCE.find("Set:string").unwrap();
    let function_end = SOURCE.find("};").unwrap() + 1;
    let local_name = SOURCE.find("let Set").unwrap() + 4;
    let local_use = SOURCE.find("throw Set").unwrap() + 6;
    let call_name = SOURCE.rfind("A()").unwrap();
    for record in &mut fixture.document.files {
        record.content_hash = hash;
        record.evidence.source = Some(full_source(0, raw.len()));
    }
    for provenance in &mut fixture.document.provenance {
        provenance.input_sources = vec![full_source(0, raw.len())];
        provenance.evidence_sources = provenance.input_sources.clone();
    }
    fixture.document.entities[0].evidence.source = Some(full_source(0, raw.len()));
    fixture.document.entities[1].evidence.source =
        Some(full_source(member, member + "Set:string".len()));
    fixture.document.entities[2].evidence.source = Some(full_source(0, function_end));
    let local = fixture.add_entity(14, "Set", file, EntityKind::Variable, Some(function));
    let entity = fixture.document.entities.last_mut().unwrap();
    entity.language = "typescript".to_owned();
    entity.tier = AnalysisTier::TierD;
    entity.evidence.source = Some(full_source(local_name, local_name + 3));
    let local_definition =
        fixture.add_occurrence(23, "Set", file, OccurrenceRole::Definition, Some(function));
    let call = fixture.add_occurrence(24, "A", file, OccurrenceRole::CallSite, Some(module));
    let function_name = SOURCE.find("A(").unwrap();
    for site in &mut fixture.document.occurrences {
        if site.id == local_definition {
            site.source = full_source(local_name, local_name + 3);
            site.evidence.source = Some(site.source.clone());
            site.syntax_kind = "typescript.identifier.definition".to_owned();
            site.target = OccurrenceTarget::Resolved { symbol: local };
        } else if site.id == call {
            site.source = full_source(call_name, call_name + 1);
            site.evidence.source = Some(site.source.clone());
            site.syntax_kind = "typescript.identifier.call".to_owned();
        } else if site.role == OccurrenceRole::Reference {
            site.source = full_source(local_use, local_use + 3);
            site.evidence.source = Some(site.source.clone());
            site.enclosing = Some(function);
        } else if site.syntax_kind == FUNCTION_RETURN_FIELD {
            site.source = full_source(member, member + 3);
            site.evidence.source = Some(full_source(member, member + "Set:string".len()));
        } else {
            site.source = full_source(function_name, function_name + 1);
            site.evidence.source = Some(full_source(0, function_end));
        }
    }
    fixture.document.relations[0].evidence.source =
        Some(full_source(member, member + "Set:string".len()));
    fixture.document.relations.push(RelationRecord {
        id: FactId::from_bytes([33; 20]),
        repository,
        generation,
        subject: RelationEndpoint::Entity(function),
        object: RelationEndpoint::Entity(local),
        predicate: RelationPredicate::Contains,
        provenance: fixture.provenance,
        confidence: Confidence::new(399).unwrap(),
        evidence_kind: EvidenceKind::Syntax,
        evidence: FactEvidence {
            source: Some(full_source(local_name, local_name + 3)),
            derivation: Vec::new(),
        },
    });
    fixture.validate();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let context = ResolverFactContext::new(hash);
    let full = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let streamed = engine
        .apply_document(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let (bounded, estimate) = engine
        .apply_document_bounded(fixture.document, context, &cancellation)
        .unwrap();
    assert!(estimate.fits());
    assert_eq!(full.document, streamed);
    assert_eq!(streamed, bounded);
    for (role, source, expected) in [
        (
            OccurrenceRole::Reference,
            full_source(local_use, local_use + 3),
            local,
        ),
        (
            OccurrenceRole::CallSite,
            full_source(call_name, call_name + 1),
            function,
        ),
    ] {
        let occurrence = selected_occurrence(&bounded, role, &source);
        match &occurrence.target {
            OccurrenceTarget::Resolved { symbol } => assert_eq!(*symbol, expected),
            OccurrenceTarget::Candidates {
                symbols,
                total_count,
                completeness,
            } => {
                assert_eq!(symbols, &[expected]);
                assert_eq!(*total_count, 1);
                assert_eq!(*completeness, CoverageStatus::Complete);
            }
            other => panic!("the actual written binding remains available: {other:?}"),
        }
        assert_ne!(expected, field);
    }
    assert!(
        bounded
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(function)
                && edge.object == RelationEndpoint::Entity(field))
    );
}

fn parameter_field_fixture(role: OccurrenceRole, cross_file: bool) -> Fixture {
    const SOURCE: &str = "function A(p:{Set:string}){}; Set; type T=Set; Set();";
    let mut fixture = field_fixture(FUNCTION_RETURN_FIELD, role, cross_file);
    let raw = format!("{SOURCE:<64}");
    assert_eq!(raw.len(), usize::try_from(SOURCE_BYTES).unwrap());
    fixture.content_hash = content_hash(raw.as_bytes());
    let file = fixture.primary_file;
    let function = fixture.document.entities[2].id;
    let field = fixture.document.entities[1].id;
    let field_definition = fixture.document.occurrences[1].id;
    let parameter = fixture.add_entity(14, "p", file, EntityKind::Parameter, Some(function));
    let parameter_definition =
        fixture.add_occurrence(23, "p", file, OccurrenceRole::Definition, Some(function));
    let repository = fixture.document.repository;
    let generation = fixture.document.generation;
    let hash = fixture.content_hash;
    let at = |file, start, end| {
        source_ref(
            repository,
            generation,
            file,
            hash,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
    };
    let member = SOURCE.find("Set:string").unwrap();
    let name = SOURCE.find("p:").unwrap();
    let function_end = SOURCE.find("};").unwrap() + 1;
    for record in &mut fixture.document.files {
        record.content_hash = hash;
        record.evidence.source = Some(at(record.id, 0, raw.len()));
    }
    for provenance in &mut fixture.document.provenance {
        provenance.input_sources = fixture
            .document
            .files
            .iter()
            .map(|record| at(record.id, 0, raw.len()))
            .collect();
        provenance.evidence_sources = provenance.input_sources.clone();
    }
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
        entity.tier = AnalysisTier::TierD;
        entity.evidence.source = Some(if entity.id == field {
            entity.container = Some(ContainerRef::Entity(parameter));
            at(file, member, member + "Set:string".len())
        } else if entity.id == parameter {
            at(file, name, name + 1)
        } else if entity.id == function {
            at(file, 0, function_end)
        } else {
            at(file, 0, raw.len())
        });
    }
    for site in &mut fixture.document.occurrences {
        if site.id == field_definition {
            site.source = at(file, member, member + 3);
            site.evidence.source = Some(at(file, member, member + "Set:string".len()));
            site.syntax_kind = PARAMETER_FIELD.to_owned();
            site.enclosing = Some(parameter);
        } else if site.id == parameter_definition {
            site.source = at(file, name, name + 1);
            site.evidence.source = Some(site.source.clone());
            site.syntax_kind = "typescript.identifier.definition".to_owned();
            site.target = OccurrenceTarget::Resolved { symbol: parameter };
        } else if site.role == OccurrenceRole::Definition {
            let start = SOURCE.find("A(").unwrap();
            site.source = at(file, start, start + 1);
            site.evidence.source = Some(at(file, 0, function_end));
        } else {
            let start = match role {
                OccurrenceRole::Reference => SOURCE.find("; Set;").unwrap() + 2,
                OccurrenceRole::TypeUse => SOURCE.find("T=Set").unwrap() + 2,
                OccurrenceRole::CallSite => SOURCE.rfind("Set").unwrap(),
                _ => unreachable!(),
            };
            site.source = at(site.file, start, start + 3);
            site.evidence.source = Some(site.source.clone());
        }
    }
    fixture.document.relations[0].subject = RelationEndpoint::Entity(parameter);
    fixture.document.relations[0].evidence.source =
        Some(at(file, member, member + "Set:string".len()));
    fixture.document.relations.push(RelationRecord {
        id: FactId::from_bytes([33; 20]),
        repository,
        generation,
        subject: RelationEndpoint::Entity(function),
        object: RelationEndpoint::Entity(parameter),
        predicate: RelationPredicate::Contains,
        provenance: fixture.provenance,
        confidence: Confidence::new(399).unwrap(),
        evidence_kind: EvidenceKind::Syntax,
        evidence: FactEvidence {
            source: Some(at(file, name, name + 1)),
            derivation: Vec::new(),
        },
    });
    fixture.validate();
    fixture
}

#[test]
fn parameter_fields_preserve_named_parameters_local_bindings_and_imports() {
    for (kind, source) in [
        (EntityKind::Parameter, "function A(Set:{Set:string}){Set};"),
        (
            EntityKind::Variable,
            "function A(p:{Set:string}){let Set;Set};",
        ),
        (
            EntityKind::Import,
            "import {Set} from'm';function A(p:{Set:string}){};Set;",
        ),
    ] {
        for mislabeled_binding in [false, true] {
            let mut fixture = parameter_field_fixture(OccurrenceRole::Reference, false);
            let raw = format!("{source:<64}");
            assert_eq!(raw.len(), usize::try_from(SOURCE_BYTES).unwrap());
            fixture.content_hash = content_hash(raw.as_bytes());
            let file = fixture.primary_file;
            let module = fixture.document.entities[0].id;
            let field = fixture.document.entities[1].id;
            let function = fixture.document.entities[2].id;
            let parameter = fixture.document.entities[3].id;
            let field_definition = fixture.document.occurrences[1].id;
            let parameter_definition = fixture.document.occurrences[3].id;
            let own_name = source
                .find(if kind == EntityKind::Parameter {
                    "Set:"
                } else {
                    "p:"
                })
                .unwrap();
            let own_length = if kind == EntityKind::Parameter { 3 } else { 1 };
            let name = match kind {
                EntityKind::Parameter => own_name,
                EntityKind::Variable => source.find("let Set").unwrap() + 4,
                EntityKind::Import => source.find("{Set}").unwrap() + 1,
                _ => unreachable!(),
            };
            let parent = if kind == EntityKind::Import {
                module
            } else {
                function
            };
            let binding = if kind == EntityKind::Parameter {
                parameter
            } else {
                fixture.add_entity(15, "Set", file, kind, Some(parent))
            };
            let binding_definition = if kind == EntityKind::Parameter {
                parameter_definition
            } else {
                fixture.add_occurrence(24, "Set", file, OccurrenceRole::Definition, Some(parent))
            };
            let repository = fixture.document.repository;
            let generation = fixture.document.generation;
            let hash = fixture.content_hash;
            let at = |start, end| {
                source_ref(
                    repository,
                    generation,
                    file,
                    hash,
                    u64::try_from(start).unwrap(),
                    u64::try_from(end).unwrap(),
                )
            };
            let member = source.find("Set:string").unwrap();
            let function_start = source.find("function A").unwrap();
            let function_end = source.find("};").unwrap() + 1;
            let use_name = source.rfind("Set").unwrap();
            for record in &mut fixture.document.files {
                record.content_hash = hash;
                record.evidence.source = Some(at(0, raw.len()));
            }
            for provenance in &mut fixture.document.provenance {
                provenance.input_sources = vec![at(0, raw.len())];
                provenance.evidence_sources = provenance.input_sources.clone();
            }
            for entity in &mut fixture.document.entities {
                entity.evidence.source = Some(if entity.id == field {
                    at(member, member + "Set:string".len())
                } else if entity.id == binding {
                    entity.language = "typescript".to_owned();
                    entity.tier = AnalysisTier::TierD;
                    entity.canonical_name = "Set".to_owned();
                    entity.display_name = "Set".to_owned();
                    entity.qualified_name = "fixture::Set".to_owned();
                    at(name, name + 3)
                } else if entity.id == parameter {
                    at(own_name, own_name + own_length)
                } else if entity.id == function {
                    at(function_start, function_end)
                } else {
                    at(0, raw.len())
                });
            }
            for site in &mut fixture.document.occurrences {
                if site.id == field_definition {
                    site.source = at(member, member + 3);
                    site.evidence.source = Some(at(member, member + "Set:string".len()));
                } else if site.id == binding_definition {
                    site.source = at(name, name + 3);
                    site.evidence.source = Some(site.source.clone());
                    site.syntax_kind = if mislabeled_binding {
                        PARAMETER_FIELD
                    } else {
                        "typescript.identifier.definition"
                    }
                    .to_owned();
                    site.syntactic_text_hash = content_hash(b"Set");
                    site.target = OccurrenceTarget::Resolved { symbol: binding };
                } else if site.id == parameter_definition {
                    site.source = at(own_name, own_name + own_length);
                    site.evidence.source = Some(site.source.clone());
                } else if site.role == OccurrenceRole::Definition {
                    let start = source.find("A(").unwrap();
                    site.source = at(start, start + 1);
                    site.evidence.source = Some(at(function_start, function_end));
                } else {
                    site.source = at(use_name, use_name + 3);
                    site.evidence.source = Some(site.source.clone());
                    site.enclosing = Some(parent);
                    site.target = OccurrenceTarget::Candidates {
                        symbols: vec![field, binding],
                        total_count: 2,
                        completeness: CoverageStatus::Complete,
                    };
                }
            }
            fixture.document.relations[0].evidence.source =
                Some(at(member, member + "Set:string".len()));
            fixture.document.relations[1].evidence.source =
                Some(at(own_name, own_name + own_length));
            fixture.validate();
            let expected_entities = fixture.document.entities.clone();
            let use_source = at(use_name, use_name + 3);
            let engine = ResolutionEngine::default();
            let context = ResolverFactContext::new(hash);
            let cancellation = Cancellation::new();
            let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
            assert_eq!(batch.decisions.len(), 1);
            assert!(
                matches!(
                    &batch.decisions[0].outcome,
                    ResolutionOutcome::Candidates {
                        symbols, total_count: 1, completeness: CoverageStatus::Complete, ..
                    } if symbols == &[binding]
                ),
                "{kind:?}, mislabeled_binding={mislabeled_binding}"
            );
            let full = engine
                .apply(fixture.document.clone(), context, &cancellation)
                .unwrap();
            let streamed = engine
                .apply_document(fixture.document.clone(), context, &cancellation)
                .unwrap();
            let (bounded, estimate) = engine
                .apply_document_bounded(fixture.document.clone(), context, &cancellation)
                .unwrap();
            assert!(estimate.fits());
            assert_eq!(full.document, streamed);
            assert_eq!(streamed, bounded);
            assert_eq!(bounded.entities, expected_entities);
            assert_eq!(
                selected_occurrence(&bounded, OccurrenceRole::Reference, &use_source).target,
                OccurrenceTarget::Candidates {
                    symbols: vec![binding],
                    total_count: 1,
                    completeness: CoverageStatus::Complete,
                }
            );
            assert!(
                bounded
                    .relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parameter)
                        && edge.object == RelationEndpoint::Entity(field))
            );
            let mut producer_owned = fixture.document;
            producer_owned.occurrences[0].target = OccurrenceTarget::Resolved { symbol: binding };
            let (preserved, _) = engine
                .apply_document_bounded(producer_owned, context, &cancellation)
                .unwrap();
            assert_eq!(
                selected_occurrence(&preserved, OccurrenceRole::Reference, &use_source).target,
                OccurrenceTarget::Resolved { symbol: binding }
            );
        }
    }
}
