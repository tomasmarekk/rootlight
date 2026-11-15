//! Constant TypeScript rejections may share work across lexical owners.
//! Eligible candidates and every other scoring input retain their original
//! context; isolated decisions provide an exact explanation oracle.

use super::*;

const MATCHES: usize = 7;
const SITES: usize = 4;

fn rejected_fixture(role: OccurrenceRole) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.document.version = rootlight_ir::NormalizedIrVersion::V1_3;
    for (id, kind) in [
        (10, EntityKind::Parameter),
        (11, EntityKind::Field),
        (12, EntityKind::TypeParameter),
        (13, EntityKind::MarkupElement),
        (14, EntityKind::Function),
        (15, EntityKind::Class),
        (16, EntityKind::Module),
    ] {
        fixture.add_entity(id, "shared", fixture.primary_file, kind, None);
    }
    for context in 0..u8::try_from(SITES).unwrap() {
        let owner = fixture.add_entity(
            30 + context,
            &format!("owner{context}"),
            fixture.primary_file,
            EntityKind::Function,
            None,
        );
        fixture.add_occurrence(
            50 + context,
            "shared",
            fixture.primary_file,
            role,
            Some(owner),
        );
    }
    let field = SymbolId::from_bytes([11; 20]);
    fixture.add_occurrence(
        70,
        "shared",
        fixture.primary_file,
        OccurrenceRole::Definition,
        None,
    );
    let definition = fixture.document.occurrences.last_mut().unwrap();
    definition.target = OccurrenceTarget::Resolved { symbol: field };
    definition.syntax_kind = "typescript.type_alias.property_identifier.definition".to_owned();
    for file in &mut fixture.document.files {
        file.language = "typescript".to_owned();
        file.path = "src/main.ts".to_owned();
    }
    fixture.document.provenance[0].language = "typescript".to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = if (14..=16).contains(&entity.id.as_bytes()[0]) {
            "fixture-foreign"
        } else {
            "typescript"
        }
        .to_owned();
        entity.qualified_name = format!(
            "fixture::{}::{}",
            entity.id.as_bytes()[0],
            entity.canonical_name
        );
    }
    for (index, occurrence) in fixture.document.occurrences.iter_mut().enumerate() {
        if occurrence.role != OccurrenceRole::Definition {
            occurrence.syntax_kind = "typescript.identifier.use".to_owned();
            let start = 16 + u64::try_from(index).unwrap();
            occurrence.source = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                occurrence.file,
                fixture.content_hash,
                start,
                start + 1,
            );
            occurrence.evidence.source = Some(occurrence.source.clone());
        }
    }
    fixture.validate();
    fixture
}

fn assert_isolated_decisions(
    fixture: &Fixture,
    engine: &ResolutionEngine,
) -> rootlight_resolve::ResolutionBatch {
    let cancellation = Cancellation::new();
    let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
    let mut isolated = Vec::new();
    for decision in &batch.decisions {
        let mut input = fixture.document.clone();
        // Definition markers are candidate fences, not disposable test noise.
        input.occurrences.retain(|occurrence| {
            matches!(
                occurrence.role,
                OccurrenceRole::Definition | OccurrenceRole::Declaration
            ) || occurrence.id == decision.occurrence
        });
        let independent = engine.resolve(&input, &cancellation).unwrap();
        assert_eq!(independent.decisions, vec![decision.clone()]);
        isolated.extend(independent.decisions);
    }
    isolated.sort_unstable_by_key(|decision| decision.occurrence);
    assert_eq!(batch.decisions, isolated);
    batch
}

#[test]
fn constant_typescript_rejections_share_work_across_distinct_enclosing_contexts() {
    for role in [
        OccurrenceRole::CallSite,
        OccurrenceRole::TypeUse,
        OccurrenceRole::InheritanceUse,
        OccurrenceRole::ImplementationUse,
        OccurrenceRole::ImportUse,
    ] {
        for candidate_limit in [1, 8] {
            let fixture = rejected_fixture(role);
            let engine = ResolutionEngine::new(
                ResolutionLimits::with_work_limit(candidate_limit, MATCHES + SITES).unwrap(),
            );
            assert_eq!(
                engine
                    .estimate_work(&fixture.document, &Cancellation::new())
                    .unwrap()
                    .required,
                MATCHES + SITES
            );
            let batch = assert_isolated_decisions(&fixture, &engine);
            assert_eq!(batch.decisions.len(), SITES);
            for decision in &batch.decisions {
                assert!(matches!(
                    decision.outcome,
                    ResolutionOutcome::Unresolved {
                        reason: UnresolvedReason::UnsupportedTargetKind,
                        ..
                    }
                ));
                assert!(decision.explanation.candidates.is_empty());
                assert_eq!(
                    decision.explanation.rejected_total,
                    u64::try_from(MATCHES).unwrap()
                );
                assert_eq!(
                    decision.explanation.rejected_candidates.len(),
                    candidate_limit.min(MATCHES)
                );
                if candidate_limit == 8 {
                    assert!(
                        decision
                            .explanation
                            .rejected_candidates
                            .iter()
                            .any(|candidate| candidate.reason == RejectionReason::LanguageMismatch)
                    );
                    assert!(
                        decision
                            .explanation
                            .rejected_candidates
                            .iter()
                            .any(
                                |candidate| candidate.reason == RejectionReason::TargetKindMismatch
                            )
                    );
                    if matches!(
                        role,
                        OccurrenceRole::TypeUse
                            | OccurrenceRole::InheritanceUse
                            | OccurrenceRole::ImplementationUse
                    ) {
                        assert!(
                            decision
                                .explanation
                                .rejected_candidates
                                .iter()
                                .any(|candidate| candidate.symbol
                                    == SymbolId::from_bytes([12; 20])
                                    && candidate.reason == RejectionReason::MissingLexicalEvidence)
                        );
                    }
                }
            }
            let context = ResolverFactContext::new(fixture.content_hash);
            let applied = engine
                .apply(fixture.document.clone(), context, &Cancellation::new())
                .unwrap();
            assert_eq!(applied.batch, batch);
            assert_eq!(
                engine
                    .apply_document(fixture.document.clone(), context, &Cancellation::new())
                    .unwrap(),
                applied.document
            );
            let (bounded, estimate) = engine
                .apply_document_bounded(fixture.document.clone(), context, &Cancellation::new())
                .unwrap();
            assert_eq!(estimate.required, MATCHES + SITES);
            assert_eq!(bounded, applied.document);
            let mut reversed = fixture.document.clone();
            reversed.occurrences.reverse();
            reversed.entities.reverse();
            assert_eq!(
                engine.resolve(&reversed, &Cancellation::new()).unwrap(),
                batch
            );
        }
    }
}

#[test]
fn eligible_singleton_and_reference_roles_keep_their_actual_enclosing_scores() {
    for role in [OccurrenceRole::TypeUse, OccurrenceRole::Reference] {
        let mut fixture = rejected_fixture(role);
        let remote = fixture.add_file(2, "src/remote.ts");
        fixture.document.files.last_mut().unwrap().language = "typescript".to_owned();
        let target = fixture.add_entity(
            80,
            "shared",
            remote,
            EntityKind::Class,
            Some(SymbolId::from_bytes([30; 20])),
        );
        fixture.document.entities.last_mut().unwrap().language = "typescript".to_owned();
        fixture.validate();
        let engine = ResolutionEngine::new(
            ResolutionLimits::with_work_limit(16, (MATCHES + 2) * SITES).unwrap(),
        );
        assert_eq!(
            engine
                .estimate_work(&fixture.document, &Cancellation::new())
                .unwrap()
                .required,
            (MATCHES + 2) * SITES
        );
        let batch = assert_isolated_decisions(&fixture, &engine);
        let first = batch
            .decisions
            .iter()
            .find(|decision| decision.occurrence == FactId::from_bytes([50; 20]))
            .unwrap();
        let sibling = batch
            .decisions
            .iter()
            .find(|decision| decision.occurrence == FactId::from_bytes([51; 20]))
            .unwrap();
        let first_score = first
            .explanation
            .candidates
            .iter()
            .find(|candidate| candidate.symbol == target)
            .unwrap();
        let sibling_score = sibling
            .explanation
            .candidates
            .iter()
            .find(|candidate| candidate.symbol == target)
            .unwrap();
        assert!(
            first_score
                .positive_signals
                .contains(&ResolutionSignal::SameScope)
        );
        assert!(
            !sibling_score
                .positive_signals
                .contains(&ResolutionSignal::SameScope)
        );
        assert_ne!(first_score.score, sibling_score.score);
    }
}

#[test]
fn rejected_contexts_keep_role_syntax_provenance_and_tier_partitions() {
    let mut fixture = rejected_fixture(OccurrenceRole::CallSite);
    let mut alternate = fixture.document.provenance[0].clone();
    alternate.id = FactId::from_bytes([90; 20]);
    alternate.tier = AnalysisTier::TierD;
    alternate.build_context = BuildContextIdentity::new(content_hash(b"different-context"));
    fixture.document.provenance.push(alternate);
    let originals = fixture.document.occurrences[..SITES].to_vec();
    for (group, role) in [
        (0, OccurrenceRole::TypeUse),
        (1, OccurrenceRole::InheritanceUse),
        (2, OccurrenceRole::ImplementationUse),
        (3, OccurrenceRole::ImportUse),
        (4, OccurrenceRole::CallSite),
        (5, OccurrenceRole::CallSite),
    ] {
        for (index, original) in originals[..2].iter().enumerate() {
            let mut site = original.clone();
            site.id = FactId::from_bytes([100 + group * 2 + u8::try_from(index).unwrap(); 20]);
            site.role = role;
            if group == 4 {
                site.provenance = FactId::from_bytes([90; 20]);
            }
            if group == 5 {
                site.syntax_kind = "typescript.other.call".to_owned();
            }
            let start = 30 + u64::from(group) * 2 + u64::try_from(index).unwrap();
            site.source = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                site.file,
                fixture.content_hash,
                start,
                start + 1,
            );
            site.evidence.source = Some(site.source.clone());
            fixture.document.occurrences.push(site);
        }
    }
    fixture.validate();
    let sites = SITES + 12;
    let required = MATCHES * 7 + sites;
    let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(8, required).unwrap());
    assert_eq!(
        engine
            .estimate_work(&fixture.document, &Cancellation::new())
            .unwrap()
            .required,
        required
    );
    assert_eq!(
        assert_isolated_decisions(&fixture, &engine).decisions.len(),
        sites
    );
}

#[test]
fn rejected_context_work_boundaries_and_generation_selection_are_exact() {
    let mut fixture = rejected_fixture(OccurrenceRole::CallSite);
    let required = MATCHES + SITES;
    let exact = ResolutionEngine::new(ResolutionLimits::with_work_limit(1, required).unwrap());
    assert_eq!(
        exact
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap()
            .decisions
            .len(),
        SITES
    );
    let short = ResolutionEngine::new(ResolutionLimits::with_work_limit(1, required - 1).unwrap());
    assert_eq!(
        short
            .estimate_work(&fixture.document, &Cancellation::new())
            .unwrap()
            .required,
        required
    );
    assert!(
        matches!(short.resolve(&fixture.document, &Cancellation::new()), Err(ResolutionError::WorkLimit { maximum }) if maximum == required - 1)
    );
    let target = fixture.add_entity(85, "kept", fixture.primary_file, EntityKind::Variable, None);
    fixture.document.entities.last_mut().unwrap().language = "typescript".to_owned();
    fixture.add_occurrence(
        86,
        "kept",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.document.occurrences.last_mut().unwrap().syntax_kind =
        "typescript.identifier.reference".to_owned();
    fixture.validate();
    let limits = IrLimits::default();
    let support = ExtensionSupport::default();
    let chunk =
        rootlight_ir::CanonicalNormalizedFileChunk::new(&fixture.document, &limits, &support)
            .unwrap();
    let mut expected = None;
    for generation in 3..7u8 {
        for reverse in [false, true] {
            let mut input = chunk
                .rebind(
                    GenerationId::from_bytes([generation; 20]),
                    &limits,
                    &support,
                )
                .unwrap();
            if reverse {
                input.entities.reverse();
                input.occurrences.reverse();
                input.provenance.reverse();
            }
            for budget in [1, 2, required + 1, required + 2] {
                let engine =
                    ResolutionEngine::new(ResolutionLimits::with_work_limit(8, budget).unwrap());
                let (applied, estimate) = engine
                    .apply_document_bounded(
                        input.clone(),
                        ResolverFactContext::new(fixture.content_hash),
                        &Cancellation::new(),
                    )
                    .unwrap();
                assert_eq!(estimate.required, required + 2);
                let selected = applied
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role != OccurrenceRole::Definition
                            && !matches!(site.target, OccurrenceTarget::Unresolved { .. })
                    })
                    .map(|site| {
                        let span = site.source.span();
                        let OccurrenceTarget::Resolved { symbol } = site.target else {
                            panic!("kept has one exact ordinary Variable")
                        };
                        let entity = applied
                            .entities
                            .iter()
                            .find(|entity| entity.id == symbol)
                            .unwrap();
                        (
                            entity.canonical_name.clone(),
                            span.start_byte(),
                            span.end_byte(),
                        )
                    })
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(selected.len(), usize::from(budget >= 2));
                if budget >= 2 {
                    if let Some(expected) = &expected {
                        assert_eq!(&selected, expected);
                    } else {
                        expected = Some(selected);
                    }
                }
            }
        }
    }
    assert_eq!(
        fixture
            .document
            .entities
            .iter()
            .find(|entity| entity.id == target)
            .unwrap()
            .canonical_name,
        "kept"
    );
}
