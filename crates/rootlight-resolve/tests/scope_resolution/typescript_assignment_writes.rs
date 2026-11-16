//! Native assignment targets retain separate general References and Write effects.
//! These resolver fixtures model certified arrow/method output; parser and service
//! acceptance tests separately establish how that native evidence is produced.

use std::collections::BTreeMap;

use super::*;

fn fixture(arrow: bool) -> Fixture {
    let body = "let promise;({promise,cb}=createPromiseCallback())";
    let text = if arrow {
        format!(
            "function createBundleRenderer(){{return{{a:(cb?)=>{{{body}}},b:(cb?)=>{{{body}}}}}}}"
        )
    } else {
        format!("const renderer={{a(cb?){{{body}}},b(cb?){{{body}}}}};")
    } + " opaque;";
    let mut fixture = Fixture::new();
    fixture.content_hash = content_hash(text.as_bytes());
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
    let whole = source(0, text.len());
    let producer = &mut fixture.document.provenance[0];
    producer.language = "typescript".into();
    producer.tier = AnalysisTier::TierD;
    producer.input_sources = vec![whole.clone()];
    producer.evidence_sources = vec![whole.clone()];
    producer.id = rootlight_ir::derive_provenance_record_id(producer).unwrap();
    fixture.provenance = producer.id;
    let file_record = &mut fixture.document.files[0];
    file_record.path = "src/renderer.ts".into();
    file_record.language = "typescript".into();
    file_record.byte_length = u64::try_from(text.len()).unwrap();
    file_record.content_hash = hash;
    file_record.provenance = fixture.provenance;
    file_record.evidence.source = Some(whole.clone());
    let outer = arrow
        .then(|| fixture.add_entity(10, "createBundleRenderer", file, EntityKind::Function, None));
    for (ordinal, owner_name) in [(0u8, "a"), (1, "b")] {
        let cb_name = text
            .match_indices("cb?")
            .nth(usize::from(ordinal))
            .unwrap()
            .0;
        let scope_start = text[..cb_name].rfind(owner_name).unwrap();
        let scope_end = text[cb_name..].find(")}").unwrap() + cb_name + 2;
        let owner = outer.unwrap_or_else(|| {
            fixture.add_entity(10 + ordinal, owner_name, file, EntityKind::Method, None)
        });
        let owner_full = if arrow {
            source(0, text.len() - " opaque;".len())
        } else {
            source(scope_start, scope_end)
        };
        let owner_record = fixture
            .document
            .entities
            .iter_mut()
            .find(|entity| entity.id == owner)
            .unwrap();
        owner_record.language = "typescript".into();
        owner_record.tier = AnalysisTier::TierD;
        owner_record.evidence.source = Some(owner_full.clone());
        if !fixture.document.occurrences.iter().any(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: owner })
        }) {
            let name = if arrow {
                "createBundleRenderer"
            } else {
                owner_name
            };
            let start = if arrow {
                "function ".len()
            } else {
                scope_start
            };
            fixture.add_occurrence(30 + ordinal, name, file, OccurrenceRole::Definition, None);
            let definition = fixture.document.occurrences.last_mut().unwrap();
            definition.source = source(start, start + name.len());
            definition.evidence.source = Some(owner_full);
            definition.syntax_kind = "typescript.identifier.definition".into();
            definition.target = OccurrenceTarget::Resolved { symbol: owner };
            definition.confidence = Confidence::new(900).unwrap();
            definition.id = rootlight_ir::derive_occurrence_record_id(definition).unwrap();
        }
        let variable_name = cb_name + text[cb_name..].find("promise;").unwrap();
        let assignment_start = cb_name + text[cb_name..].find("{promise,cb}=").unwrap();
        let assignment_end = assignment_start + "{promise,cb}=createPromiseCallback()".len();
        let assignment = source(assignment_start, assignment_end);
        for (slot, name, binder, write_start, kind) in [
            (
                0u8,
                "promise",
                variable_name,
                assignment_start + 1,
                EntityKind::Variable,
            ),
            (
                1,
                "cb",
                cb_name,
                assignment_start + 9,
                EntityKind::Parameter,
            ),
        ] {
            let target = fixture.add_entity(20 + ordinal * 2 + slot, name, file, kind, Some(owner));
            let target_source = source(binder, binder + name.len());
            let target_record = fixture
                .document
                .entities
                .iter_mut()
                .find(|entity| entity.id == target)
                .unwrap();
            target_record.language = "typescript".into();
            target_record.tier = AnalysisTier::TierD;
            target_record.evidence.source = Some(target_source.clone());
            fixture.add_occurrence(
                40 + ordinal * 8 + slot * 3,
                name,
                file,
                OccurrenceRole::Definition,
                Some(owner),
            );
            let definition = fixture.document.occurrences.last_mut().unwrap();
            definition.source = target_source.clone();
            definition.evidence.source = Some(target_source);
            definition.syntax_kind = "typescript.identifier.definition".into();
            definition.target = OccurrenceTarget::Resolved { symbol: target };
            definition.confidence = Confidence::new(900).unwrap();
            definition.id = rootlight_ir::derive_occurrence_record_id(definition).unwrap();
            for role in [OccurrenceRole::Reference, OccurrenceRole::Write] {
                fixture.add_occurrence(0, name, file, role, Some(owner));
                let site = fixture.document.occurrences.last_mut().unwrap();
                site.source = source(write_start, write_start + name.len());
                site.syntax_kind = if role == OccurrenceRole::Reference {
                    "typescript.identifier.reference"
                } else {
                    "typescript.destructuring_assignment.write"
                }
                .into();
                site.target = OccurrenceTarget::Resolved { symbol: target };
                site.confidence = Confidence::new(900).unwrap();
                site.evidence = if role == OccurrenceRole::Write {
                    FactEvidence {
                        source: Some(assignment.clone()),
                        derivation: vec![FactRef::Entity(target)],
                    }
                } else {
                    FactEvidence {
                        source: Some(site.source.clone()),
                        derivation: Vec::new(),
                    }
                };
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
                let mut edge = RelationRecord {
                    id: FactId::from_bytes([0; 20]),
                    repository,
                    generation,
                    subject: RelationEndpoint::Occurrence(site.id),
                    object: RelationEndpoint::Entity(target),
                    predicate: if role == OccurrenceRole::Write {
                        RelationPredicate::Writes
                    } else {
                        RelationPredicate::RefersTo
                    },
                    provenance: site.provenance,
                    confidence: site.confidence,
                    evidence_kind: EvidenceKind::Derived,
                    evidence: site.evidence.clone(),
                };
                edge.id = rootlight_ir::derive_relation_record_id(&edge).unwrap();
                fixture.document.relations.push(edge);
            }
        }
        let callee = "createPromiseCallback";
        let call_start = assignment_end - callee.len() - 2;
        fixture.add_occurrence(
            60 + ordinal,
            callee,
            file,
            OccurrenceRole::CallSite,
            Some(owner),
        );
        let call = fixture.document.occurrences.last_mut().unwrap();
        call.source = source(call_start, call_start + callee.len());
        call.evidence.source = Some(call.source.clone());
        call.syntax_kind = "typescript.call.call".into();
        call.id = rootlight_ir::derive_occurrence_record_id(call).unwrap();
    }
    // Unrelated same-spelled candidates force a genuinely bounded generic pass.
    for identity in 70..73 {
        fixture.add_entity(identity, "opaque", file, EntityKind::Variable, outer);
        let entity = fixture.document.entities.last_mut().unwrap();
        entity.language = "typescript".into();
        entity.tier = AnalysisTier::TierD;
    }
    fixture.add_occurrence(80, "opaque", file, OccurrenceRole::Reference, outer);
    let opaque = fixture.document.occurrences.last_mut().unwrap();
    let opaque_start = text.rfind("opaque").unwrap();
    opaque.source = source(opaque_start, opaque_start + "opaque".len());
    opaque.evidence.source = Some(opaque.source.clone());
    opaque.syntax_kind = "typescript.identifier.reference".into();
    opaque.id = rootlight_ir::derive_occurrence_record_id(opaque).unwrap();
    fixture.validate();
    fixture
}

fn assert_native_preserved(before: &NormalizedIrDocument, after: &NormalizedIrDocument) {
    let before_entities = before
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect::<BTreeMap<_, _>>();
    let after_entities = after
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(before_entities.len(), before.entities.len());
    assert_eq!(after_entities.len(), after.entities.len());
    assert_eq!(before_entities, after_entities);
    for definition in before
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition)
    {
        assert!(after.occurrences.contains(definition));
    }
    let native = before
        .occurrences
        .iter()
        .filter(|site| {
            matches!(site.role, OccurrenceRole::Reference | OccurrenceRole::Write)
                && matches!(site.target, OccurrenceTarget::Resolved { .. })
        })
        .collect::<Vec<_>>();
    assert_eq!(native.len(), 8);
    for site in native {
        assert!(
            after.occurrences.contains(site),
            "native same-span role lost exact source authority"
        );
        assert_eq!(
            site.id,
            rootlight_ir::derive_occurrence_record_id(site).unwrap()
        );
        let peers = after
            .occurrences
            .iter()
            .filter(|peer| {
                peer.source == site.source
                    && matches!(peer.role, OccurrenceRole::Reference | OccurrenceRole::Write)
            })
            .collect::<Vec<_>>();
        assert_eq!(peers.len(), 2);
        assert_ne!(peers[0].id, peers[1].id);
        assert_eq!(peers[0].target, peers[1].target);
        assert_eq!(peers[0].enclosing, peers[1].enclosing);
    }
    for edge in &before.relations {
        assert!(after.relations.contains(edge));
    }
    for call in before
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite)
    {
        assert!(
            after.occurrences.contains(call),
            "RHS call changed while preserving assignment effects"
        );
    }
    assert_eq!(
        after
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Writes)
            .count(),
        4
    );
    assert_eq!(
        after
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::RefersTo)
            .count(),
        4
    );
    assert_eq!(before.occurrences.len(), after.occurrences.len());
    validate_ir_document(after, &IrLimits::default(), &ExtensionSupport::default()).unwrap();
}

#[test]
fn native_arrow_and_method_assignment_effects_survive_every_generic_apply_path() {
    for arrow in [false, true] {
        let fixture = fixture(arrow);
        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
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
            assert_native_preserved(&fixture.document, &output);
            let repeated = engine
                .apply_document(
                    output.clone(),
                    ResolverFactContext::new(fixture.content_hash),
                    &cancellation,
                )
                .unwrap();
            assert_native_preserved(&output, &repeated);
        }
    }
}

#[test]
fn tiny_generic_budget_preserves_both_same_span_roles_and_sibling_targets() {
    for arrow in [false, true] {
        let fixture = fixture(arrow);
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
        assert_native_preserved(&fixture.document, &output);
    }
}
