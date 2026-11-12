//! Local TypeAlias visibility belongs to native lexical evidence.
//! Resolver scoring and incoming candidate cleanup preserve certified uses and
//! refusals while ordinary aliases retain the existing spelling contract.

use super::*;

const LOCAL_DEFINITION: &str = "typescript.local_type_alias.type_identifier.definition";
const INSIDE_TYPE_USE: &str = "typescript.local_type_alias.type_use.reference";
const UNAVAILABLE_TYPE_USE: &str = "typescript.local_type_alias.unavailable_type_use.reference";
const LOCAL_TEXT: &str = "function f(){type A={};let i:A;}let o:A;type Q=ns.A;A;A();";
const ROOT_TEXT: &str = "type A={};let i:A;let o:A;type Q=ns.A;A;A();";

fn alias_fixture(marker: &str, role: OccurrenceRole, cross_file: bool) -> (Fixture, SymbolId) {
    let mut fixture = Fixture::new();
    let local = marker == LOCAL_DEFINITION;
    let text = if local { LOCAL_TEXT } else { ROOT_TEXT };
    let raw = format!("{text:<64}");
    assert_eq!(raw.len(), usize::try_from(SOURCE_BYTES).unwrap());
    fixture.content_hash = content_hash(raw.as_bytes());
    let module = fixture.add_entity(9, "module", fixture.primary_file, EntityKind::Module, None);
    let owner = if local {
        fixture.add_entity(
            8,
            "f",
            fixture.primary_file,
            EntityKind::Function,
            Some(module),
        )
    } else {
        module
    };
    let alias = fixture.add_entity(
        10,
        "A",
        fixture.primary_file,
        EntityKind::TypeAlias,
        Some(owner),
    );
    let file = if cross_file {
        fixture.add_file(2, "src/other.ts")
    } else {
        fixture.primary_file
    };
    let use_site = fixture.add_occurrence(20, "A", file, role, (!cross_file).then_some(module));
    fixture.add_occurrence(
        21,
        "A",
        fixture.primary_file,
        OccurrenceRole::Definition,
        Some(owner),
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
    let declaration = text.find("type A={};").unwrap();
    let name = declaration + "type ".len();
    let end = declaration + "type A={};".len();
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
        entity.tier = AnalysisTier::TierD;
        let (start, finish) = if entity.id == alias {
            (declaration, end)
        } else if entity.id == owner && local {
            (0, text.find("let o:").unwrap())
        } else {
            (0, raw.len())
        };
        entity.evidence.source = Some(full_source(fixture.primary_file, start, finish));
    }
    for site in &mut fixture.document.occurrences {
        let start = if site.id != use_site {
            name
        } else {
            match role {
                OccurrenceRole::Reference => text.find(";A;").unwrap() + 1,
                OccurrenceRole::TypeUse => text.find("o:A").unwrap() + 2,
                OccurrenceRole::CallSite => text.rfind("A()").unwrap(),
                _ => panic!("only written local alias uses"),
            }
        };
        site.source = full_source(site.file, start, start + 1);
        site.evidence.source = Some(site.source.clone());
        if site.id == use_site {
            site.syntax_kind = match role {
                OccurrenceRole::Reference => "typescript.identifier.reference",
                OccurrenceRole::TypeUse => "typescript.type_identifier.reference",
                OccurrenceRole::CallSite => "typescript.identifier.call",
                _ => unreachable!(),
            }
            .to_owned();
        } else {
            site.syntax_kind = marker.to_owned();
            site.target = OccurrenceTarget::Resolved { symbol: alias };
            site.evidence.source = Some(full_source(fixture.primary_file, declaration, end));
        }
    }
    fixture.validate();
    (fixture, alias)
}

fn selected<'a>(
    document: &'a NormalizedIrDocument,
    role: OccurrenceRole,
    source: &SourceRef,
) -> &'a OccurrenceRecord {
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.role == role && &site.source == source)
        .collect::<Vec<_>>();
    assert_eq!(
        sites.len(),
        1,
        "one exact written occurrence survives application"
    );
    sites[0]
}

fn apply_all(fixture: &Fixture) -> NormalizedIrDocument {
    let engine = ResolutionEngine::default();
    let context = ResolverFactContext::new(fixture.content_hash);
    let cancellation = Cancellation::new();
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
    bounded
}

fn add_ordinary_alias(fixture: &mut Fixture) -> SymbolId {
    let file = fixture.add_file(2, "src/ordinary.ts");
    let raw = format!("{ROOT_TEXT:<64}");
    let hash = content_hash(raw.as_bytes());
    let full = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        file,
        hash,
        0,
        64,
    );
    let record = fixture.document.files.last_mut().unwrap();
    record.language = "typescript".to_owned();
    record.content_hash = hash;
    record.evidence.source = Some(full.clone());
    fixture.document.provenance[0]
        .input_sources
        .push(full.clone());
    fixture.document.provenance[0].evidence_sources.push(full);
    let alias = fixture.add_entity(11, "A", file, EntityKind::TypeAlias, None);
    let entity = fixture.document.entities.last_mut().unwrap();
    entity.language = "typescript".to_owned();
    entity.tier = AnalysisTier::TierD;
    entity.evidence.source = Some(source_ref(
        fixture.document.repository,
        fixture.document.generation,
        file,
        hash,
        0,
        u64::try_from("type A={};".len()).unwrap(),
    ));
    alias
}

#[test]
fn local_alias_names_require_producer_scoped_type_uses() {
    for role in [
        OccurrenceRole::Reference,
        OccurrenceRole::TypeUse,
        OccurrenceRole::CallSite,
    ] {
        for cross_file in [false, true] {
            for stored in [false, true] {
                let (mut fixture, alias) = alias_fixture(LOCAL_DEFINITION, role, cross_file);
                if stored {
                    fixture.document.occurrences[0].target = OccurrenceTarget::Candidates {
                        symbols: vec![alias],
                        total_count: 1,
                        completeness: CoverageStatus::Complete,
                    };
                }
                fixture.validate();
                let source = fixture.document.occurrences[0].source.clone();
                let batch = ResolutionEngine::default()
                    .resolve(&fixture.document, &Cancellation::new())
                    .unwrap();
                assert_eq!(batch.decisions.len(), 1);
                let decision = &batch.decisions[0];
                assert!(matches!(
                    decision.outcome,
                    ResolutionOutcome::Unresolved { .. }
                ));
                assert!(decision.explanation.candidates.is_empty());
                assert_eq!(decision.explanation.rejected_total, 1);
                assert_eq!(decision.explanation.rejected_candidates.len(), 1);
                assert_eq!(decision.explanation.rejected_candidates[0].symbol, alias);
                assert_eq!(
                    decision.explanation.rejected_candidates[0].reason,
                    if role == OccurrenceRole::CallSite {
                        RejectionReason::TargetKindMismatch
                    } else {
                        RejectionReason::MissingLexicalEvidence
                    }
                );
                let applied = apply_all(&fixture);
                assert!(matches!(
                    selected(&applied, role, &source).target,
                    OccurrenceTarget::Unresolved { .. }
                ));
            }
        }
    }
}

#[test]
fn stored_local_alias_candidates_are_retracted_before_bounded_admission() {
    for completeness in [CoverageStatus::Complete, CoverageStatus::Bounded] {
        for mixed in [false, true] {
            let (mut fixture, alias) =
                alias_fixture(LOCAL_DEFINITION, OccurrenceRole::TypeUse, false);
            let ordinary = mixed.then(|| add_ordinary_alias(&mut fixture));
            let symbols = ordinary.map_or_else(|| vec![alias], |other| vec![alias, other]);
            let count = u64::try_from(symbols.len()).unwrap()
                + u64::from(completeness == CoverageStatus::Bounded);
            let site = &mut fixture.document.occurrences[0];
            site.target = OccurrenceTarget::Candidates {
                symbols: symbols.clone(),
                total_count: count,
                completeness,
            };
            let source = site.source.clone();
            let old = site.id;
            for (index, target) in symbols.iter().enumerate() {
                fixture.document.relations.push(RelationRecord {
                    id: FactId::from_bytes([30 + u8::try_from(index).unwrap(); 20]),
                    repository: fixture.document.repository,
                    generation: fixture.document.generation,
                    subject: RelationEndpoint::Occurrence(old),
                    object: RelationEndpoint::Entity(*target),
                    predicate: RelationPredicate::UsesType,
                    provenance: fixture.provenance,
                    confidence: Confidence::new(0).unwrap(),
                    evidence_kind: EvidenceKind::Derived,
                    evidence: FactEvidence {
                        source: Some(source.clone()),
                        derivation: vec![FactRef::Fact(old)],
                    },
                });
            }
            let entity = fixture
                .document
                .entities
                .iter()
                .find(|entity| entity.id == alias)
                .unwrap();
            let Some(ContainerRef::Entity(owner)) = entity.container else {
                panic!("local alias owner")
            };
            fixture.document.relations.push(RelationRecord {
                id: FactId::from_bytes([32; 20]),
                repository: fixture.document.repository,
                generation: fixture.document.generation,
                subject: RelationEndpoint::Entity(owner),
                object: RelationEndpoint::Entity(alias),
                predicate: RelationPredicate::Declares,
                provenance: fixture.provenance,
                confidence: Confidence::new(0).unwrap(),
                evidence_kind: EvidenceKind::Syntax,
                evidence: entity.evidence.clone(),
            });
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
                "incoming cleanup runs before exhausted spelling admission"
            );
            let site = selected(&bounded, OccurrenceRole::TypeUse, &source);
            if let Some(ordinary) = ordinary {
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Candidates {
                        symbols: vec![ordinary],
                        total_count: count - 1,
                        completeness,
                    }
                );
                let edges = bounded
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::UsesType
                            && edge.object == RelationEndpoint::Entity(ordinary)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].subject, RelationEndpoint::Occurrence(site.id));
            } else {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            }
            assert!(
                !bounded
                    .relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::UsesType
                        && edge.object == RelationEndpoint::Entity(alias))
            );
            assert_eq!(
                bounded
                    .relations
                    .iter()
                    .filter(|edge| edge.predicate == RelationPredicate::Declares
                        && edge.object == RelationEndpoint::Entity(alias)
                        && edge.subject == RelationEndpoint::Entity(owner))
                    .count(),
                1,
                "authored declaration ownership survives candidate-edge cleanup"
            );
        }
    }
}

#[test]
fn producer_type_uses_and_ordinary_aliases_keep_their_contracts() {
    for marker in [
        "typescript.type_identifier.definition",
        "typescript.local_type_alias.type_identifier.definition.near",
    ] {
        let (fixture, alias) = alias_fixture(marker, OccurrenceRole::TypeUse, false);
        let source = fixture.document.occurrences[0].source.clone();
        let applied = apply_all(&fixture);
        assert!(
            matches!(&selected(&applied, OccurrenceRole::TypeUse, &source).target,
            OccurrenceTarget::Candidates { symbols, total_count: 1, completeness: CoverageStatus::Complete }
                if symbols == &[alias]),
            "unmarked/root alias lookup remains generic"
        );
    }
    let (mut fixture, alias) = alias_fixture(LOCAL_DEFINITION, OccurrenceRole::TypeUse, false);
    fixture.document.occurrences[1].role = OccurrenceRole::Declaration;
    fixture.validate();
    let source = fixture.document.occurrences[0].source.clone();
    let applied = apply_all(&fixture);
    assert!(
        matches!(&selected(&applied, OccurrenceRole::TypeUse, &source).target,
        OccurrenceTarget::Candidates { symbols, .. } if symbols.contains(&alias)),
        "the exact Definition role is required to restrict a type alias"
    );
    for role in [
        OccurrenceRole::Reference,
        OccurrenceRole::TypeUse,
        OccurrenceRole::CallSite,
    ] {
        let (mut fixture, alias) = alias_fixture(LOCAL_DEFINITION, role, false);
        fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: alias };
        fixture.validate();
        let source = fixture.document.occurrences[0].source.clone();
        assert!(
            ResolutionEngine::default()
                .resolve(&fixture.document, &Cancellation::new())
                .unwrap()
                .decisions
                .is_empty()
        );
        let applied = apply_all(&fixture);
        assert_eq!(
            selected(&applied, role, &source).target,
            OccurrenceTarget::Resolved { symbol: alias }
        );
    }
    for label in [INSIDE_TYPE_USE, UNAVAILABLE_TYPE_USE] {
        let (mut fixture, alias) = alias_fixture(LOCAL_DEFINITION, OccurrenceRole::TypeUse, false);
        let ordinary = add_ordinary_alias(&mut fixture);
        assert_ne!(
            ordinary, alias,
            "a generic competitor could otherwise replace native visibility"
        );
        let site = &mut fixture.document.occurrences[0];
        site.syntax_kind = label.to_owned();
        if label == INSIDE_TYPE_USE {
            let start = LOCAL_TEXT.find("i:A").unwrap() + 2;
            site.source = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                u64::try_from(start).unwrap(),
                u64::try_from(start + 1).unwrap(),
            );
            site.evidence.source = Some(site.source.clone());
            site.enclosing = Some(SymbolId::from_bytes([8; 20]));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![alias],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
        }
        let source = site.source.clone();
        let target = site.target.clone();
        fixture.validate();
        assert!(
            ResolutionEngine::default()
                .resolve(&fixture.document, &Cancellation::new())
                .unwrap()
                .decisions
                .is_empty()
        );
        let applied = apply_all(&fixture);
        assert_eq!(
            selected(&applied, OccurrenceRole::TypeUse, &source).target,
            target,
            "native local TypeUse proof or refusal must bypass both generic scoring and candidate cleanup: {label}"
        );
    }
    for label in [
        "typescript.type_member_name.reference",
        "typescript.type_namespace_member.reference",
        "typescript.type_query_member_name.reference",
    ] {
        let (mut fixture, alias) = alias_fixture(LOCAL_DEFINITION, OccurrenceRole::TypeUse, false);
        let start = LOCAL_TEXT.find("ns.A").unwrap() + 3;
        let site = &mut fixture.document.occurrences[0];
        site.source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            fixture.primary_file,
            fixture.content_hash,
            u64::try_from(start).unwrap(),
            u64::try_from(start + 1).unwrap(),
        );
        site.evidence.source = Some(site.source.clone());
        site.syntax_kind = label.to_owned();
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![alias],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        let source = site.source.clone();
        let target = site.target.clone();
        fixture.validate();
        let applied = apply_all(&fixture);
        assert_eq!(
            selected(&applied, OccurrenceRole::TypeUse, &source).target,
            target,
            "qualified producer targets retain the existing contract"
        );
    }
}
