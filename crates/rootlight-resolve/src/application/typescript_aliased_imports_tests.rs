use super::*;
use rootlight_ids::{FileId, GenerationId, RepositoryId};
use rootlight_ir::{EntityRecord, EntityVisibility, FileRecord};

#[test]
fn alias_pair_is_atomic_at_work_and_output_limits_and_restores_native_graph() {
    let repository = RepositoryId::from_bytes([1; 16]);
    let generation = GenerationId::from_bytes([2; 20]);
    let file = FileId::from_bytes([3; 20]);
    let owner = SymbolId::from_bytes([4; 20]);
    let base = BTreeSet::from([SymbolId::from_bytes([5; 20])]);
    let targets = BTreeSet::from([SymbolId::from_bytes([5; 20]), SymbolId::from_bytes([6; 20])]);
    let text = "import { value as local } from './target';\nbeforeAll(() => {});";
    let file_end = u64::try_from(text.len()).unwrap();
    let source = |start, end| {
        SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, start, end).unwrap(),
            content_hash(text.as_bytes()),
            None,
        )
    };
    let complete = source(0, file_end);
    let site = source(9, 14);
    let evidence = |source| FactEvidence {
        source: Some(source),
        derivation: Vec::new(),
    };
    let context = BuildContextIdentity::new(content_hash(b"alias-application-fixture"));
    let mut native = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository,
        generation,
        producer_kind: ProducerKind::Derivation,
        producer: ProducerIdentity::new("rootlight-project-semantics", "1", context.digest())
            .unwrap(),
        binary_digest: content_hash(b"project"),
        frontend_version: Some("rootlight-project-structural-v1".to_owned()),
        language: "typescript".to_owned(),
        tier: AnalysisTier::TierB,
        build_context: context,
        input_sources: vec![complete.clone()],
        evidence_sources: vec![complete.clone()],
        derivation_parents: Vec::new(),
        rule: Some("rootlight.project-structural.v1".to_owned()),
    };
    native.id = derive_provenance_record_id(&native).unwrap();
    let occurrence = |role| {
        let mut value = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            file,
            source: site.clone(),
            role,
            enclosing: Some(owner),
            target: target(&base).unwrap(),
            syntactic_text_hash: content_hash(b"value"),
            syntax_kind: crate::typescript::aliased_imports::SYNTAX.to_owned(),
            provenance: native.id,
            confidence: Confidence::new(900).unwrap(),
            evidence: evidence(site.clone()),
        };
        value.id = derive_occurrence_record_id(&value).unwrap();
        value
    };
    let reference = occurrence(OccurrenceRole::Reference);
    let import_use = occurrence(OccurrenceRole::ImportUse);
    let native_edges = edges([&reference, &import_use], &base, None).unwrap();
    let selection = || Selection {
        proofs: vec![Proof {
            reference: reference.clone(),
            import_use: import_use.clone(),
            native_edges: native_edges.clone(),
            base: base.clone(),
            targets: targets.clone(),
            statement: complete.clone(),
            inputs: vec![complete.clone()],
            parents: Vec::new(),
            applicable_programs: 1,
        }],
        compiler: Some((AnalysisTier::TierB, context, Vec::new())),
    };
    let mut original = NormalizedIrDocument::empty(repository, generation);
    original.files.push(FileRecord {
        id: file,
        repository,
        generation,
        path: "entry.ts".to_owned(),
        path_locator: None,
        content_hash: complete.content_hash(),
        byte_length: file_end,
        language: "typescript".to_owned(),
        encoding: "utf-8".to_owned(),
        generated: false,
        provenance: native.id,
        evidence: evidence(complete.clone()),
    });
    let entity = |id, name: &str| EntityRecord {
        id,
        repository,
        generation,
        kind: EntityKind::Function,
        language: "typescript".to_owned(),
        tier: AnalysisTier::TierB,
        canonical_name: name.to_owned(),
        display_name: name.to_owned(),
        qualified_name: name.to_owned(),
        container: None,
        visibility: EntityVisibility::Public,
        flags: Vec::new(),
        provenance: native.id,
        evidence: evidence(site.clone()),
    };
    original.entities.push(entity(owner, "owner"));
    original
        .entities
        .extend(targets.iter().copied().map(|id| entity(id, "value")));
    original.provenance.push(native.clone());
    original
        .occurrences
        .extend([reference.clone(), import_use.clone()]);
    original.relations.clone_from(&native_edges);

    let cancellation = Cancellation::new();
    let limits = IrLimits::default();
    let resolver = ProducerIdentity::new(RESOLVER_PROVIDER_NAME, "1", context.digest()).unwrap();
    let resolver_context = ResolverFactContext::new(content_hash(b"resolver"));
    let apply_with_usage = |document: &mut NormalizedIrDocument,
                            limits: &IrLimits,
                            usage: Option<IrDocumentUsage>,
                            work: &mut ResolutionWorkBudget| {
        apply_selected(
            document,
            &resolver,
            resolver_context,
            (selection(), None),
            (limits, usage, ParentCustody::default()),
            work,
            &cancellation,
        )
    };
    let apply = |document: &mut NormalizedIrDocument,
                 limits: &IrLimits,
                 work: &mut ResolutionWorkBudget| {
        apply_with_usage(document, limits, None, work)
    };
    let mut selected = original.clone();
    let mut work = ResolutionWorkBudget::new(100_000);
    apply(&mut selected, &limits, &mut work).unwrap();
    let required = work.consumed();
    println!("fresh alias base work: {required}");
    let expected_target = target(&targets).unwrap();
    let [selected_reference, selected_import_use] = selected.occurrences.as_slice() else {
        panic!("exact pair required");
    };
    assert_eq!(selected_reference.role, OccurrenceRole::Reference);
    assert_eq!(selected_import_use.role, OccurrenceRole::ImportUse);
    assert_eq!(selected_reference.target, expected_target);
    assert_eq!(selected_import_use.target, expected_target);
    assert_eq!(selected_reference.source, site);
    assert_eq!(selected_import_use.source, site);
    assert_eq!(selected_reference.enclosing, Some(owner));
    assert_eq!(selected_import_use.enclosing, Some(owner));
    assert_ne!(selected_reference.id, reference.id);
    assert_ne!(selected_import_use.id, import_use.id);
    assert_eq!(
        selected_reference.provenance,
        selected_import_use.provenance
    );
    assert_eq!(selected.provenance.len(), 2);
    assert!(owns(&selected.provenance[1]));
    let expected_edges = edges(
        [selected_reference, selected_import_use],
        &targets,
        Some((&base, native.id)),
    )
    .unwrap();
    let mut actual_edges = selected.relations.clone();
    actual_edges.sort_unstable_by_key(|edge| edge.id);
    assert_eq!(actual_edges, expected_edges);
    assert_eq!(selected.entities, original.entities);
    validate_ir_document(&selected, &limits, &ExtensionSupport::default()).unwrap();

    let provenance_sample = |ordinal: u8, parent: FactRef| {
        let mut record = native.clone();
        record.binary_digest = content_hash(&[ordinal]);
        record.derivation_parents = vec![parent];
        record.id = derive_provenance_record_id(&record).unwrap();
        record
    };
    let remap = BTreeMap::from([(FactId::from_bytes([61; 20]), FactId::from_bytes([62; 20]))]);
    let probe = |document: &NormalizedIrDocument, complete: bool| {
        let mut witness = ParentProbe::default();
        ensure_nonrelation_remap_with_observers(
            document,
            &remap,
            |_| {},
            |_| {},
            |_, row| complete || row.role == OccurrenceRole::Reference,
            |_| {},
            Some(&mut witness),
        )?;
        Ok::<_, ResolutionError>(witness.seal(document))
    };
    let apply_with_custody = |document: &mut NormalizedIrDocument,
                              witness: ParentCustody,
                              work: &mut ResolutionWorkBudget| {
        work.consume_many(witness.work)?;
        apply_selected(
            document,
            &resolver,
            resolver_context,
            (selection(), None),
            (&limits, None, witness),
            work,
            &cancellation,
        )
    };
    let mut parents = original.clone();
    parents
        .provenance
        .extend((0..32).map(|ordinal| provenance_sample(ordinal, FactRef::Entity(owner))));
    let sparse_rewrite = || {
        let mut rewrite = Rewrite::new(&original);
        rewrite.before.occurrences.clone_from(&original.occurrences);
        rewrite.before.relations.clone_from(&original.relations);
        rewrite.after.occurrences.clone_from(&selected.occurrences);
        rewrite.after.relations.clone_from(&selected.relations);
        rewrite
            .after
            .provenance
            .extend_from_slice(&selected.provenance[original.provenance.len()..]);
        rewrite
    };
    let commit_sparse = |document: &mut NormalizedIrDocument, work: &mut ResolutionWorkBudget| {
        let usage = IrDocumentUsage::measure(document, &limits).unwrap();
        sparse_rewrite().commit_at_ordinals(
            document,
            RewriteOrdinals {
                occurrences: vec![0, 1],
                relations: vec![0, 1],
            },
            (&limits, usage),
            work,
            &cancellation,
        )
    };
    let finish_sparse = |document, ids: RewrittenFactIds| {
        rootlight_ir::canonicalize_ir_document_after_fact_rewrite(
            document,
            &limits,
            &ExtensionSupport::default(),
            &ids.retired,
            &ids.introduced,
        )
    };
    let mut many = parents.clone();
    many.provenance
        .extend((32..192).map(|ordinal| provenance_sample(ordinal, FactRef::Entity(owner))));
    let mut full = many.clone();
    let mut full_work = ResolutionWorkBudget::new(100_000);
    let full_usage = IrDocumentUsage::measure(&full, &limits).unwrap();
    sparse_rewrite()
        .commit(
            &mut full,
            Some((&limits, Some(full_usage), ParentCustody::default())),
            &mut full_work,
            &cancellation,
        )
        .unwrap();
    let mut sparse = many.clone();
    let mut sparse_work = ResolutionWorkBudget::new(100_000);
    let ids = commit_sparse(&mut sparse, &mut sparse_work)
        .unwrap()
        .unwrap();
    assert_eq!(sparse, full);
    assert!(sparse_work.consumed() < full_work.consumed());
    assert_eq!(
        finish_sparse(sparse, ids).unwrap(),
        canonicalize_ir_document(full, &limits, &ExtensionSupport::default()).unwrap()
    );
    let mut no_budget = many.clone();
    assert!(matches!(
        commit_sparse(
            &mut no_budget,
            &mut ResolutionWorkBudget::new(sparse_work.consumed() - 1),
        ),
        Err(ResolutionError::WorkLimit { .. })
    ));
    assert_eq!(no_budget, many);
    let mut collision = many.clone();
    collision.occurrences.push(selected.occurrences[0].clone());
    let ids = commit_sparse(&mut collision, &mut ResolutionWorkBudget::new(100_000))
        .unwrap()
        .unwrap();
    assert!(matches!(
        finish_sparse(collision, ids),
        Err(rootlight_ir::IrDocumentValidationError::InvalidFactRewrite(
            _
        ))
    ));
    let mut cross_domain = many.clone();
    let mut duplicate_identity = native.clone();
    duplicate_identity.id = selected.occurrences[0].id;
    cross_domain.provenance.push(duplicate_identity);
    let ids = commit_sparse(&mut cross_domain, &mut ResolutionWorkBudget::new(100_000))
        .unwrap()
        .unwrap();
    assert_eq!(
        finish_sparse(cross_domain, ids),
        Err(
            rootlight_ir::IrDocumentValidationError::DuplicateUnequalFactId(
                selected.occurrences[0].id,
            )
        )
    );
    let mut incoming = many.clone();
    let mut incoming_edge = native_edges[0].clone();
    incoming_edge.subject = RelationEndpoint::Entity(owner);
    incoming_edge.object = RelationEndpoint::Occurrence(reference.id);
    incoming_edge.id = derive_relation_record_id(&incoming_edge).unwrap();
    incoming.relations.push(incoming_edge);
    let ids = commit_sparse(&mut incoming, &mut ResolutionWorkBudget::new(100_000))
        .unwrap()
        .unwrap();
    assert_eq!(
        finish_sparse(incoming, ids),
        Err(rootlight_ir::IrDocumentValidationError::MissingOccurrence(
            reference.id
        ))
    );
    let mut dependent_provenance = many.clone();
    dependent_provenance
        .provenance
        .push(provenance_sample(193, FactRef::Fact(native_edges[0].id)));
    let ids = commit_sparse(
        &mut dependent_provenance,
        &mut ResolutionWorkBudget::new(100_000),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        finish_sparse(dependent_provenance, ids),
        Err(rootlight_ir::IrDocumentValidationError::MissingDerivation(
            FactRef::Fact(native_edges[0].id)
        ))
    );
    let mut dangling = many;
    dangling.files[0]
        .evidence
        .derivation
        .push(FactRef::Fact(reference.id));
    let ids = commit_sparse(&mut dangling, &mut ResolutionWorkBudget::new(100_000))
        .unwrap()
        .unwrap();
    assert_eq!(
        finish_sparse(dangling, ids),
        Err(rootlight_ir::IrDocumentValidationError::MissingDerivation(
            FactRef::Fact(reference.id)
        ))
    );

    let mut standalone = parents.clone();
    let mut standalone_work = ResolutionWorkBudget::new(100_000);
    apply(&mut standalone, &limits, &mut standalone_work).unwrap();
    let mut shared = parents.clone();
    let witness = probe(&shared, true).unwrap();
    let probe_work = witness.work;
    let subset_work = 2 + native_edges.len();
    let mut shared_work = ResolutionWorkBudget::new(100_000);
    apply_with_custody(&mut shared, witness, &mut shared_work).unwrap();
    assert_eq!(shared, standalone);
    assert_eq!(
        shared_work.consumed() + 32,
        standalone_work.consumed() + probe_work + subset_work
    );
    assert!(shared_work.consumed() < standalone_work.consumed());

    for (mut fallback, witness, subset_work) in [
        {
            let document = parents.clone();
            let incomplete = probe(&document, false).unwrap();
            (document, incomplete, subset_work)
        },
        (parents.clone(), probe(&parents, true).unwrap(), 0),
    ] {
        let probe_work = witness.work;
        let mut fallback_work = ResolutionWorkBudget::new(100_000);
        apply_with_custody(&mut fallback, witness, &mut fallback_work).unwrap();
        assert_eq!(fallback, standalone);
        assert_eq!(
            fallback_work.consumed(),
            standalone_work.consumed() + probe_work + subset_work
        );
    }

    for retired in [reference.id, native_edges[0].id] {
        let mut blocked = parents.clone();
        blocked
            .provenance
            .push(provenance_sample(40, FactRef::Fact(retired)));
        let before = blocked.clone();
        let witness = probe(&blocked, true).unwrap();
        assert!(matches!(
            apply_with_custody(
                &mut blocked,
                witness,
                &mut ResolutionWorkBudget::new(100_000)
            ),
            Err(ResolutionError::UnsupportedIdentityRemap)
        ));
        assert_eq!(blocked, before);
    }
    let mut package_conflict = parents;
    package_conflict.provenance.push(provenance_sample(
        41,
        FactRef::Fact(FactId::from_bytes([61; 20])),
    ));
    assert!(matches!(
        probe(&package_conflict, true),
        Err(ResolutionError::UnsupportedIdentityRemap)
    ));

    let mut declined = original.clone();
    let mut only_three_edges = limits.clone();
    only_three_edges.max_relations = 3;
    apply(
        &mut declined,
        &only_three_edges,
        &mut ResolutionWorkBudget::new(100_000),
    )
    .unwrap();
    assert_eq!(declined, original);
    assert!(matches!(
        apply(
            &mut declined,
            &limits,
            &mut ResolutionWorkBudget::new(required - 1)
        ),
        Err(ResolutionError::WorkLimit { .. })
    ));
    assert_eq!(declined, original);

    let mut restored = selected.clone();
    let mut restore_work = ResolutionWorkBudget::new(100_000);
    invalidate(&mut restored, &mut restore_work, &cancellation).unwrap();
    assert_eq!(restored, original);
    let mut denied_restore = selected.clone();
    let mut insufficient = ResolutionWorkBudget::new(restore_work.consumed() - 1);
    assert!(matches!(
        invalidate(&mut denied_restore, &mut insufficient, &cancellation),
        Err(ResolutionError::WorkLimit { .. })
    ));
    assert_eq!(denied_restore, selected);
    apply(
        &mut restored,
        &limits,
        &mut ResolutionWorkBudget::new(required),
    )
    .unwrap();
    assert_eq!(restored, selected);

    let mut unrelated = native_edges[0].clone();
    unrelated.subject = RelationEndpoint::Entity(owner);
    unrelated.id = derive_relation_record_id(&unrelated).unwrap();
    let mut mixed = original.clone();
    mixed.relations.insert(1, unrelated.clone());
    let original_mixed = mixed.clone();
    let mut mixed_work = ResolutionWorkBudget::new(100_000);
    apply(&mut mixed, &limits, &mut mixed_work).unwrap();
    println!("fresh alias mixed work: {}", mixed_work.consumed());
    assert_eq!(mixed.relations[1], unrelated);
    assert_eq!(mixed.provenance[0], native);
    assert_eq!(mixed.provenance[1], selected.provenance[1]);
    let rewritten_subjects = BTreeMap::from([
        (
            RelationEndpoint::Occurrence(reference.id),
            RelationEndpoint::Occurrence(selected_reference.id),
        ),
        (
            RelationEndpoint::Occurrence(import_use.id),
            RelationEndpoint::Occurrence(selected_import_use.id),
        ),
    ]);
    for position in [0, 2] {
        let old = &original_mixed.relations[position];
        let expected = expected_edges
            .iter()
            .find(|edge| {
                edge.subject == rewritten_subjects[&old.subject] && edge.object == old.object
            })
            .unwrap();
        assert_eq!(&mixed.relations[position], expected);
    }
    assert!(
        mixed.relations[3..].iter().eq(expected_edges
            .iter()
            .filter(|edge| edge.evidence.derivation.is_empty()))
    );
    let support = ExtensionSupport::default();
    validate_ir_document(&mixed, &limits, &support).unwrap();
    invalidate(
        &mut mixed,
        &mut ResolutionWorkBudget::new(100_000),
        &cancellation,
    )
    .unwrap();
    assert_eq!(
        canonicalize_ir_document(mixed, &limits, &support).unwrap(),
        canonicalize_ir_document(original_mixed, &limits, &support).unwrap()
    );

    let package_start = u64::try_from(text.find("beforeAll").unwrap()).unwrap();
    let package_source = source(package_start, package_start + 9);
    let mut package_reference = reference.clone();
    package_reference.source = package_source.clone();
    package_reference.syntactic_text_hash = content_hash(b"beforeAll");
    package_reference.syntax_kind = package_globals::REFERENCE.to_owned();
    package_reference.evidence = evidence(package_source);
    package_reference.target = OccurrenceTarget::Unresolved {
        text_hash: package_reference.syntactic_text_hash,
    };
    package_reference.id = derive_occurrence_record_id(&package_reference).unwrap();
    let mut package_call = package_reference.clone();
    package_call.role = OccurrenceRole::CallSite;
    package_call.syntax_kind = "typescript.call.call".to_owned();
    package_call.id = derive_occurrence_record_id(&package_call).unwrap();

    let mut dependent_site = package_reference.clone();
    dependent_site
        .evidence
        .derivation
        .push(FactRef::Fact(reference.id));
    dependent_site.id = derive_occurrence_record_id(&dependent_site).unwrap();
    let mut dependent_edge = unrelated.clone();
    dependent_edge
        .evidence
        .derivation
        .push(FactRef::Fact(native_edges[0].id));
    dependent_edge.id = derive_relation_record_id(&dependent_edge).unwrap();
    let mut dependent_producer = native.clone();
    dependent_producer.rule = Some("typescript.fixture.alias-dependency".to_owned());
    dependent_producer
        .derivation_parents
        .push(FactRef::Fact(import_use.id));
    dependent_producer.id = derive_provenance_record_id(&dependent_producer).unwrap();
    let mut occurrence_dependency = original.clone();
    occurrence_dependency.occurrences.push(dependent_site);
    let mut relation_dependency = original.clone();
    relation_dependency.relations.push(dependent_edge);
    let mut provenance_dependency = original.clone();
    provenance_dependency.provenance.push(dependent_producer);
    for blocked in [
        occurrence_dependency,
        relation_dependency,
        provenance_dependency,
    ] {
        let mut unchanged = blocked.clone();
        assert!(matches!(
            apply(
                &mut unchanged,
                &limits,
                &mut ResolutionWorkBudget::new(100_000)
            ),
            Err(ResolutionError::UnsupportedIdentityRemap)
        ));
        assert_eq!(unchanged, blocked);
    }
    let package_selection = || package_globals::Selection {
        proofs: vec![package_globals::Proof {
            ordinal: original.occurrences.len(),
            reference: package_reference.clone(),
            call: package_call.id,
            full: complete.clone(),
            declaration: package_globals::Declaration {
                path: "/node_modules/@types/jest/index.d.ts".to_owned(),
                digest: content_hash(b"declare function beforeAll(): void;").to_string(),
                start: 17,
                end: 26,
                name: "beforeAll".to_owned(),
            },
            applicable_programs: 1,
        }],
        compiler: Some((AnalysisTier::TierB, context, vec![FactRef::Fact(native.id)])),
    };
    let package = |document: &mut NormalizedIrDocument, limits: &IrLimits| {
        let preparation = crate::typescript::Preparation::build(
            &document.extensions,
            &document.occurrences,
            &cancellation,
        )
        .unwrap();
        typescript_package_globals::apply_selected(
            document,
            &resolver,
            resolver_context,
            package_selection(),
            limits,
            Some(&preparation),
            &cancellation,
        )
        .unwrap()
    };
    let mut package_base = original.clone();
    package_base
        .occurrences
        .extend([package_reference.clone(), package_call.clone()]);
    let mut rejected = package_base.clone();
    let mut no_package_edge = limits.clone();
    no_package_edge.max_relations = package_base.relations.len();
    let (decisions, rejected_support) = package(&mut rejected, &no_package_edge);
    assert!(
        decisions.is_empty()
            && rejected_support.usage.is_none()
            && rejected_support.alias_relations.is_none()
    );
    assert_eq!(rejected, package_base);

    let mut relation_remap = package_base.clone();
    relation_remap.relations.resize(20, unrelated);
    let edge = &mut relation_remap.relations[0];
    edge.evidence
        .derivation
        .push(FactRef::Fact(package_reference.id));
    edge.id = derive_relation_record_id(edge).unwrap();
    let original_edge = edge.id;
    let (_, remapped_support) = package(&mut relation_remap, &limits);
    assert_ne!(relation_remap.relations[0].id, original_edge);
    assert_eq!(
        relation_remap.relations[0].evidence.derivation,
        [FactRef::Fact(relation_remap.occurrences[2].id)]
    );
    crate::typescript::aliased_imports::assert_package_relations_match_scan(
        &mut relation_remap,
        &remapped_support.alias_relations.unwrap(),
        &cancellation,
    );

    let (decisions, package_support) = package(&mut package_base, &limits);
    assert_eq!(decisions.len(), 1);
    assert_eq!(package_base.occurrences.last(), Some(&package_call));
    let shared = package_support.usage.expect("committed package usage");
    let mut checkpoints = 0;
    let measured = IrDocumentUsage::measure_with_checkpoint(&package_base, &limits, || {
        checkpoints += 1;
        true
    })
    .unwrap();
    assert_eq!(shared, measured);

    let mut tight_alias_quota = limits.clone();
    tight_alias_quota.max_relations = package_base.relations.len() + 1;
    for quota in [&limits, &tight_alias_quota] {
        let mut recomputed = package_base.clone();
        let mut reused = package_base.clone();
        let mut recomputed_work = ResolutionWorkBudget::new(100_000);
        let mut shared_work = ResolutionWorkBudget::new(100_000);
        apply(&mut recomputed, quota, &mut recomputed_work).unwrap();
        apply_with_usage(&mut reused, quota, Some(shared.clone()), &mut shared_work).unwrap();
        assert_eq!(recomputed, reused);
        assert_eq!(
            recomputed_work.consumed() - shared_work.consumed(),
            checkpoints
        );
        assert_eq!(reused == package_base, quota == &tight_alias_quota);
        validate_ir_document(&reused, quota, &support).unwrap();
    }
}
