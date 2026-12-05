//! Native module-call proofs must survive strict generation identity verification.

use super::*;
use rootlight_ir::{FactRef, RelationEndpoint, derive_relation_record_id};

struct SourceCallsProject {
    omit_calls: bool,
}

impl FirstSliceProjectAnalyzer for SourceCallsProject {
    fn provider_identity(&self) -> ContentHash {
        super::typescript_computed_methods::source_project().provider_identity()
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        let output =
            super::typescript_computed_methods::source_project().analyze(request, cancellation)?;
        let mut documents = output.into_parts().0;
        if self.omit_calls {
            for document in &mut documents {
                let removed = document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::CallSite)
                    .map(|site| site.id)
                    .collect::<BTreeSet<_>>();
                let removed_call_sources = document
                    .occurrences
                    .iter()
                    .filter(|site| removed.contains(&site.id))
                    .map(|site| site.source.clone())
                    .collect::<BTreeSet<_>>();
                let before = document.relations.len();
                document.relations.retain(|edge| {
                    !(matches!(edge.subject, RelationEndpoint::Occurrence(id) if removed.contains(&id))
                        || edge.predicate == RelationPredicate::Calls
                            && edge.evidence.source.as_ref().is_some_and(|source| {
                                removed_call_sources.contains(source)
                            }))
                });
                let relations = before - document.relations.len();
                document
                    .occurrences
                    .retain(|site| !removed.contains(&site.id));
                // Model an allowed bounded subset of real project output. This
                // omission is explicit, independent of default optional ordering.
                for coverage in &mut document.coverage_records {
                    let omitted = match coverage.domain {
                        rootlight_ir::FactDomain::Occurrences => removed.len(),
                        rootlight_ir::FactDomain::Relations => relations,
                        _ => continue,
                    };
                    let omitted = u64::try_from(omitted).unwrap();
                    coverage.indexed = coverage.indexed.checked_sub(omitted).unwrap();
                    coverage.skipped += omitted;
                    coverage.status = rootlight_ir::CoverageStatus::Bounded;
                    coverage.id = rootlight_ir::derive_coverage_record_id(coverage).unwrap();
                }
            }
        }
        Ok(FirstSliceProjectAnalysis::new_partitioned(documents, true))
    }
}

fn assert_composed_calls(document: &NormalizedIrDocument, native: &NormalizedIrDocument) {
    for original in native.occurrences.iter().filter(|site| {
        site.role == OccurrenceRole::CallSite
            && matches!(
                site.syntax_kind.as_str(),
                "typescript.direct_module_call.call" | "typescript.direct_module_call_site.call"
            )
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
    }) {
        let sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span() == original.source.span()
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("native-certified call remains resolved");
        };
        let targets = document
            .entities
            .iter()
            .filter(|entity| entity.id == symbol)
            .collect::<Vec<_>>();
        assert_eq!(targets.len(), 1);
        let definitions = document
            .occurrences
            .iter()
            .filter(|definition| {
                definition.role == OccurrenceRole::Definition
                    && definition.target == (OccurrenceTarget::Resolved { symbol })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            definitions.len(),
            1,
            "the current callee owns its physical Definition"
        );
        assert!(
            document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&site.source)),
            "missing Calls for {:?}",
            site.source.span()
        );
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Function
                    && entity.canonical_name == targets[0].canonical_name
                    && entity.evidence.source == targets[0].evidence.source)
                .count(),
            1,
            "native duplicate callee must not be imported"
        );
    }
}

#[test]
fn native_calls_survive_real_deep_project_subset_and_durable_reopen() {
    let source = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_calls/vue-util.ts"
    );
    let fixture = durable_test_tempdir();
    fs::write(fixture.path().join("util.ts"), source).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::new(SourceCallsProject { omit_calls: true }),
            &deadline(),
        )
        .unwrap()
    };
    let mut service = open();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let native = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap()
        .document()
        .clone();
    let first = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        first
            .diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.ends_with("-fallback")),
        "TypeScript project analysis must complete without fallback"
    );
    let document = service
        .loaded_generation_snapshot(first.generation)
        .unwrap();
    assert_composed_calls(document.document(), &native);
    assert!(
        document
            .document()
            .provenance
            .iter()
            .any(|producer| producer.producer_kind == rootlight_ir::ProducerKind::Derivation)
    );
    drop(document);
    assert_eq!(
        service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
            .generation,
        first.generation
    );
    drop(service);
    let mut reopened = open();
    let loaded = reopened
        .loaded_generation_snapshot(first.generation)
        .unwrap();
    let restored = loaded.document();
    assert_composed_calls(restored, &native);
    for name in ["looseEqual", "genStaticKeys"] {
        let baseline = native
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
            .unwrap();
        let owners = restored
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
            .collect::<Vec<_>>();
        let [owner] = owners.as_slice() else {
            panic!("one source declaration after project refinement for {name}: {owners:?}");
        };
        let signatures = |doc: &NormalizedIrDocument, symbol| {
            let mut observed = BTreeSet::new();
            for extension in &doc.extensions {
                if extension.namespace != rootlight_ir::LEXICAL_EXTENSION_NAMESPACE {
                    continue;
                }
                let children = if extension.version == rootlight_ir::LEXICAL_SIGNATURE_BATCH_VERSION
                {
                    rootlight_ir::decode_lexical_signature_batch_envelope(extension).unwrap()
                } else {
                    vec![extension.clone()]
                };
                for child in children {
                    let Ok(evidence) = rootlight_ir::decode_lexical_evidence_envelope(&child)
                    else {
                        continue;
                    };
                    if evidence.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                        && evidence.subject() == FactRef::Entity(symbol)
                    {
                        let source = child.evidence.source.as_ref().unwrap();
                        let span = source.span();
                        observed.insert((
                            span,
                            source.content_hash(),
                            evidence.complete_text_hash(),
                        ));
                    }
                }
            }
            observed
        };
        let required = signatures(&native, baseline.id);
        assert!(!required.is_empty());
        assert!(
            required.is_subset(&signatures(restored, owner.id)),
            "{name}"
        );
    }
    let text = std::str::from_utf8(source).unwrap();
    for (opening, spelling) in [
        ("(e: any, i: any) => {", "looseEqual(e, b[i])"),
        ("key => {", "looseEqual(a[key], b[key])"),
    ] {
        let start = text.find(spelling).unwrap();
        let end = start + "looseEqual".len();
        let opening = text[..start].rfind(opening).unwrap();
        let closing = start + text[start..].find('}').unwrap() + 1;
        let site = restored
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::CallSite
                    && row.source.span().start_byte() == u64::try_from(start).unwrap()
                    && row.source.span().end_byte() == u64::try_from(end).unwrap()
            })
            .unwrap();
        let owner = restored
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        let extent = owner.evidence.source.as_ref().unwrap().span();
        assert_eq!(owner.kind, EntityKind::Closure);
        assert_eq!(extent.start_byte(), u64::try_from(opening).unwrap());
        assert_eq!(extent.end_byte(), u64::try_from(closing).unwrap());
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("the recovered call preserves its exact target");
        };
        let endpoints = restored
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            })
            .map(|edge| edge.subject)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            endpoints,
            BTreeSet::from([
                RelationEndpoint::Occurrence(site.id),
                RelationEndpoint::Entity(owner.id),
            ])
        );
    }
    let native_owner = native
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "looseEqual")
        .unwrap();
    let owner = restored
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "looseEqual")
        .unwrap();
    let comments = native
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Documentation && site.enclosing == Some(native_owner.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(comments.len(), 2);
    for comment in comments {
        let sites = restored
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Documentation
                    && site.source.span() == comment.source.span()
                    && site.source.repository() == comment.source.repository()
                    && site.source.content_hash() == comment.source.content_hash()
            })
            .collect::<Vec<_>>();
        let [site] = sites.as_slice() else {
            panic!(
                "one restored written comment at {:?}: {sites:?}",
                comment.source.span()
            );
        };
        assert_eq!(site.source.generation(), first.generation);
        assert_eq!(site.enclosing, Some(owner.id));
        assert_eq!(site.syntactic_text_hash, comment.syntactic_text_hash);
    }
    drop(loaded);
    assert_eq!(
        reopened
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
            .generation,
        first.generation
    );
}

#[test]
fn native_calls_preserve_unmodified_project_confidence_and_follow_source_edits() {
    let fixture = durable_test_tempdir();
    let path = fixture.path().join("calls.ts");
    fs::write(&path, COMPOSED_CALLS).unwrap();
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(SourceCallsProject { omit_calls: false })),
    )
    .unwrap();
    let first = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(first.generation)
        .unwrap();
    assert!(
        first
            .diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.ends_with("-fallback")),
        "TypeScript project analysis must complete without fallback"
    );
    let project_sites = snapshot
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && snapshot.document().provenance.iter().any(|producer| {
                    producer.id == site.provenance
                        && producer.producer_kind == rootlight_ir::ProducerKind::Derivation
                })
        })
        .collect::<Vec<_>>();
    assert!(
        !project_sites.is_empty(),
        "unmodified real project output supplies call outcomes"
    );
    for site in project_sites {
        assert_eq!(site.confidence.get(), 800);
        assert!(
            snapshot
                .document()
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.confidence == site.confidence
                    && edge.provenance == site.provenance
                    && edge.evidence.source.as_ref() == Some(&site.source))
        );
    }
    drop(snapshot);
    let prefixed = format!("// λ😀\r\n{COMPOSED_CALLS}");
    let removed = COMPOSED_CALLS.replace("return target(1);", "return 1;");
    for (text, expected) in [
        (prefixed.as_str(), 3),
        (removed.as_str(), 2),
        (COMPOSED_CALLS, 3),
    ] {
        fs::write(&path, text).unwrap();
        let receipt = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert!(
            receipt
                .diagnostics
                .iter()
                .all(|diagnostic| !diagnostic.code.ends_with("-fallback")),
            "TypeScript project analysis must complete without fallback"
        );
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let calls = snapshot
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && matches!(
                        site.syntax_kind.as_str(),
                        "typescript.direct_module_call.call"
                            | "typescript.direct_module_call_site.call"
                    )
            })
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), expected);
        for site in calls {
            assert_eq!(site.source.content_hash(), content_hash(text.as_bytes()));
            assert_eq!(
                &text.as_bytes()[usize::try_from(site.source.span().start_byte()).unwrap()
                    ..usize::try_from(site.source.span().end_byte()).unwrap()],
                b"target"
            );
        }
        drop(snapshot);
        assert_eq!(
            service
                .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
                .unwrap()
                .generation,
            receipt.generation
        );
    }
}

#[test]
fn native_calls_keep_method_and_lexical_contexts_without_inventing_callers() {
    let source = concat!(
        "export function t\\u0061rget(value: unknown) { return value; }\n",
        "export const object = { render() { return target(1); } };\n",
        "export const run = () => { const value = 2; return target(value); };\n",
        "export function caller() { if (flag) { return target(3); } }\n",
    );
    let fixture = durable_test_tempdir();
    fs::write(fixture.path().join("contexts.ts"), source).unwrap();
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(SourceCallsProject { omit_calls: true })),
    )
    .unwrap();
    let structural = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let native = service
        .loaded_generation_snapshot(structural.generation)
        .unwrap()
        .document()
        .clone();
    let native_calls = native
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && matches!(site.target, OccurrenceTarget::Resolved { .. })
                && matches!(
                    site.syntax_kind.as_str(),
                    "typescript.direct_module_call.call"
                        | "typescript.direct_module_call_site.call"
                )
        })
        .collect::<Vec<_>>();
    assert_eq!(native_calls.len(), 3);
    assert!(native_calls.iter().any(|site| {
        native
            .entities
            .iter()
            .any(|entity| site.enclosing == Some(entity.id) && entity.kind == EntityKind::Method)
    }));
    let deep = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        deep.diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.ends_with("-fallback")),
        "TypeScript project analysis must complete without fallback"
    );
    let snapshot = service.loaded_generation_snapshot(deep.generation).unwrap();
    assert_composed_calls(snapshot.document(), &native);
    let native_target = native
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "target")
        .unwrap();
    let current_target = snapshot
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "target")
        .unwrap();
    let native_definition = native
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.target
                    == (OccurrenceTarget::Resolved {
                        symbol: native_target.id,
                    })
        })
        .unwrap();
    let current_definition = snapshot
        .document()
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.target
                    == (OccurrenceTarget::Resolved {
                        symbol: current_target.id,
                    })
        })
        .unwrap();
    assert_eq!(
        native_definition.source.span(),
        current_definition.source.span()
    );
    assert_eq!(
        native_definition.source.content_hash(),
        current_definition.source.content_hash()
    );
    assert_ne!(
        native_definition.syntactic_text_hash, current_definition.syntactic_text_hash,
        "producer spelling recipes differ for the same escaped physical declaration"
    );
    for original in native_calls {
        let retained = snapshot
            .document()
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span() == original.source.span()
            })
            .unwrap();
        let edge = snapshot
            .document()
            .relations
            .iter()
            .find(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&retained.source)
            })
            .unwrap();
        if original.syntax_kind == "typescript.direct_module_call_site.call" {
            assert_eq!(edge.subject, RelationEndpoint::Occurrence(retained.id));
        }
    }
}

const COMPOSED_CALLS: &str = "export function target(value: number) { return value; }\nexport function caller() { return target(1); }\ntarget(2);\nconst later = () => target(3);\n";

fn call_composition_fixture() -> (NormalizedIrDocument, NormalizedIrDocument) {
    let (mut native, _) = structural_refinement_fixture("ts", COMPOSED_CALLS);
    native.occurrences.retain(|site| {
        site.role == OccurrenceRole::Definition
            || site.role == OccurrenceRole::CallSite
                && matches!(
                    site.syntax_kind.as_str(),
                    "typescript.direct_module_call.call"
                        | "typescript.direct_module_call_site.call"
                )
    });
    native
        .relations
        .retain(|edge| edge.predicate == RelationPredicate::Calls);
    native.coverage_records.clear();
    let file = native.files[0].clone();
    let mut producer = native
        .provenance
        .iter()
        .find(|producer| producer.id == file.provenance)
        .unwrap()
        .clone();
    producer.producer_kind = rootlight_ir::ProducerKind::Derivation;
    producer.tier = AnalysisTier::TierB;
    producer.rule = Some("rootlight.project-structural.v1".into());
    producer.build_context =
        BuildContextIdentity::new(content_hash(b"authored current call composition context"));
    producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
    let mut project = NormalizedIrDocument::empty(native.repository, native.generation);
    project.version = native.version;
    let mut current_file = file;
    current_file.provenance = producer.id;
    project.files.push(current_file);
    project.provenance.push(producer.clone());
    let mut mapped = BTreeMap::new();
    while mapped.len() < native.entities.len() {
        let before = mapped.len();
        for original in &native.entities {
            if mapped.contains_key(&original.id) {
                continue;
            }
            let container = match original.container {
                Some(ContainerRef::Entity(parent)) => match mapped.get(&parent) {
                    Some(parent) => Some(ContainerRef::Entity(*parent)),
                    None => continue,
                },
                container => container,
            };
            let envelope = native
                .extensions
                .iter()
                .find(|envelope| {
                    envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                        && envelope.evidence.derivation == [FactRef::Entity(original.id)]
                })
                .unwrap();
            let mut claim = rootlight_ir::decode_symbol_identity_claim_envelope(envelope).unwrap();
            claim.container = container;
            if let Some(ContainerRef::Entity(parent)) = container {
                claim.container_identity[1..21].copy_from_slice(parent.as_bytes());
            }
            claim.build_context_discriminator = producer.build_context.digest().as_bytes().to_vec();
            claim.symbol = claim.derived_symbol();
            let mut entity = original.clone();
            entity.id = claim.symbol;
            entity.container = container;
            entity.tier = AnalysisTier::TierB;
            entity.provenance = producer.id;
            project.extensions.push(
                rootlight_ir::new_symbol_identity_claim_envelope(
                    &claim,
                    native.generation,
                    producer.id,
                    original.evidence.source.clone().unwrap(),
                )
                .unwrap(),
            );
            project.entities.push(entity);
            mapped.insert(original.id, claim.symbol);
        }
        assert_ne!(
            mapped.len(),
            before,
            "fixture containers form a closed tree"
        );
    }
    for original in native
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition)
    {
        let mut definition = original.clone();
        let OccurrenceTarget::Resolved { symbol } = original.target else {
            unreachable!();
        };
        definition.target = OccurrenceTarget::Resolved {
            symbol: mapped[&symbol],
        };
        definition.enclosing = original.enclosing.map(|symbol| mapped[&symbol]);
        definition.provenance = producer.id;
        definition.id = rootlight_ir::derive_occurrence_record_id(&definition).unwrap();
        project.occurrences.push(definition);
    }
    // These current claims intentionally use another valid producer context.
    // The real-analyzer tests separately qualify ordinary project conventions.
    assert!(
        native
            .entities
            .iter()
            .all(|entity| mapped[&entity.id] != entity.id)
    );
    (native, project)
}

#[test]
fn native_call_composition_maps_physical_declarations_and_preserves_edge_ownership() {
    let (native, mut project) = call_composition_fixture();
    let before_entities = project.entities.clone();
    let before_definitions = project.occurrences.clone();
    let consumed = crate::refinement::retain_typescript_calls_for_test(
        &mut project,
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    assert_composed_calls(&project, &native);
    assert_eq!(project.entities, before_entities);
    assert_eq!(
        project
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
            .cloned()
            .collect::<Vec<_>>(),
        before_definitions
    );
    for original in native
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite)
    {
        let retained = project
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::CallSite && site.source == original.source)
            .unwrap();
        let edge = project
            .relations
            .iter()
            .find(|edge| edge.evidence.source.as_ref() == Some(&retained.source))
            .unwrap();
        let original_edge = native
            .relations
            .iter()
            .find(|edge| edge.evidence.source.as_ref() == Some(&original.source))
            .unwrap();
        assert!(consumed.contains(&FactRef::Fact(original.id)));
        assert!(consumed.contains(&FactRef::Fact(original_edge.id)));
        assert_eq!(edge.id, derive_relation_record_id(edge).unwrap());
        assert_eq!(edge.provenance, retained.provenance);
        let OccurrenceTarget::Resolved { symbol } = retained.target else {
            unreachable!();
        };
        let mut parents = vec![FactRef::Fact(retained.id), FactRef::Entity(symbol)];
        match (original_edge.subject, edge.subject) {
            (RelationEndpoint::Entity(_), RelationEndpoint::Entity(owner)) => {
                assert_eq!(retained.enclosing, Some(owner));
                parents.push(FactRef::Entity(owner));
            }
            (RelationEndpoint::Occurrence(_), RelationEndpoint::Occurrence(id)) => {
                assert_eq!(id, retained.id)
            }
            _ => panic!("caller authority cannot change edge shape"),
        }
        parents.sort_unstable();
        parents.dedup();
        assert_eq!(edge.evidence.derivation, parents);
    }
}

#[test]
fn native_call_composition_preserves_agreeing_project_confidence_and_refuses_tampered_edges() {
    let (native, mut project) = call_composition_fixture();
    crate::refinement::retain_typescript_calls_for_test(
        &mut project,
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    let provenance = project.files[0].provenance;
    let mut remap = BTreeMap::new();
    for site in project
        .occurrences
        .iter_mut()
        .filter(|site| site.role == OccurrenceRole::CallSite)
    {
        let old = site.id;
        site.provenance = provenance;
        site.confidence = rootlight_ir::Confidence::new(800).unwrap();
        site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
        remap.insert(old, site.id);
    }
    for edge in &mut project.relations {
        if let RelationEndpoint::Occurrence(id) = &mut edge.subject {
            *id = remap[&*id];
        }
        edge.provenance = provenance;
        edge.confidence = rootlight_ir::Confidence::new(800).unwrap();
        edge.evidence.derivation.clear();
        edge.id = derive_relation_record_id(edge).unwrap();
    }
    let unchanged = project.clone();
    crate::refinement::retain_typescript_calls_for_test(
        &mut project,
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    assert_eq!(project, unchanged);
    for mutation in [false, true] {
        let mut project = unchanged.clone();
        if mutation {
            project.relations[0].confidence = rootlight_ir::Confidence::new(900).unwrap();
        } else {
            project.relations[0]
                .evidence
                .derivation
                .push(FactRef::File(project.files[0].id));
        }
        project.relations[0].id = derive_relation_record_id(&project.relations[0]).unwrap();
        let before = project.clone();
        assert!(
            crate::refinement::retain_typescript_calls_for_test(
                &mut project,
                std::slice::from_ref(&native),
                &rootlight_ir::IrLimits::default(),
                &deadline()
            )
            .is_err()
        );
        assert_eq!(project, before);
    }
}

#[test]
fn native_call_composition_rejects_stale_conflicting_and_incomplete_proofs_atomically() {
    let (native, project) = call_composition_fixture();
    for mutation in 0..6 {
        let mut native = native.clone();
        let mut project = project.clone();
        let target = native
            .occurrences
            .iter()
            .find_map(|site| {
                if site.role == OccurrenceRole::CallSite {
                    if let OccurrenceTarget::Resolved { symbol } = site.target {
                        Some(symbol)
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .unwrap();
        match mutation {
            0 => native.relations[0].evidence.derivation.clear(),
            1 => native
                .provenance
                .iter_mut()
                .find(|producer| producer.id == native.files[0].provenance)
                .unwrap()
                .input_sources
                .clear(),
            2 => native.occurrences.retain(|site| {
                site.role != OccurrenceRole::Definition
                    || site.target != (OccurrenceTarget::Resolved { symbol: target })
            }),
            3 => project.files[0].content_hash = content_hash(b"stale current source"),
            4 => {
                let callee = project
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Function && entity.canonical_name == "target"
                    })
                    .unwrap();
                let definition = project
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.target == (OccurrenceTarget::Resolved { symbol: callee.id })
                    })
                    .unwrap()
                    .clone();
                project.occurrences.push(definition);
            }
            5 => {
                crate::refinement::retain_typescript_calls_for_test(
                    &mut project,
                    std::slice::from_ref(&native),
                    &rootlight_ir::IrLimits::default(),
                    &deadline(),
                )
                .unwrap();
                let other = project
                    .entities
                    .iter()
                    .find(|entity| entity.kind == EntityKind::Module)
                    .unwrap()
                    .id;
                let site = project
                    .occurrences
                    .iter_mut()
                    .find(|site| site.role == OccurrenceRole::CallSite)
                    .unwrap();
                site.target = OccurrenceTarget::Resolved { symbol: other };
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            }
            _ => unreachable!(),
        }
        let before = project.clone();
        assert!(
            crate::refinement::retain_typescript_calls_for_test(
                &mut project,
                &[native],
                &rootlight_ir::IrLimits::default(),
                &deadline()
            )
            .is_err(),
            "mutation {mutation}"
        );
        assert_eq!(project, before);
    }
}

#[test]
fn native_call_composition_enforces_final_usage_and_cancellation_atomically() {
    let (native, project) = call_composition_fixture();
    let mut complete = project.clone();
    crate::refinement::retain_typescript_calls_for_test(
        &mut complete,
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    let usage =
        rootlight_ir::IrDocumentUsage::measure(&complete, &rootlight_ir::IrLimits::default())
            .unwrap();
    for resource in 0..5 {
        let mut project = project.clone();
        let mut limits = rootlight_ir::IrLimits::default();
        match resource {
            0 => limits.max_relations = 0,
            1 => limits.max_occurrences = project.occurrences.len(),
            2 => limits.max_total_nested_items = usage.total_nested_items() - 1,
            3 => limits.max_total_string_bytes = usage.total_string_bytes() - 1,
            4 => limits.max_nested_items_per_record = 1,
            _ => unreachable!(),
        }
        let before = project.clone();
        assert!(matches!(
            crate::refinement::retain_typescript_calls_for_test(
                &mut project,
                std::slice::from_ref(&native),
                &limits,
                &deadline()
            ),
            Err(FirstSliceError::ResourceLimit { .. })
        ));
        assert_eq!(project, before);
    }
    let cancelled = Cancellation::new();
    cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    let mut project = project;
    let before = project.clone();
    assert!(matches!(
        crate::refinement::retain_typescript_calls_for_test(
            &mut project,
            &[native],
            &rootlight_ir::IrLimits::default(),
            &cancelled
        ),
        Err(FirstSliceError::Cancelled(_))
    ));
    assert_eq!(project, before);
}

#[test]
fn typescript_module_call_survives_merge_query_and_exact_source_read() {
    let source = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_calls/vue-util.ts"
    );
    let fixture = TempDir::new().unwrap();
    fs::write(fixture.path().join("util.ts"), source).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let function = |name: &str| {
        document
            .entities
            .iter()
            .find(|row| {
                row.language == "typescript"
                    && row.kind == EntityKind::Function
                    && row.canonical_name == name
            })
            .unwrap()
    };
    let owner = function("isPromise");
    let target = function("isDef");
    let occurrence = document
        .occurrences
        .iter()
        .find(|row| {
            row.role == OccurrenceRole::CallSite
                && row.source.span().start_byte() == 2018
                && row.enclosing == Some(owner.id)
                && row.target == (OccurrenceTarget::Resolved { symbol: target.id })
        })
        .expect("the exact written call remains resolved after identity-verified merge");
    let relation = document
        .relations
        .iter()
        .find(|row| {
            row.predicate == RelationPredicate::Calls
                && row.subject == RelationEndpoint::Entity(owner.id)
                && row.object == RelationEndpoint::Entity(target.id)
                && row.evidence.source.as_ref() == Some(&occurrence.source)
        })
        .unwrap();
    let mut parents = [
        FactRef::Entity(owner.id),
        FactRef::Fact(occurrence.id),
        FactRef::Entity(target.id),
    ];
    parents.sort_unstable();
    assert_eq!(relation.evidence.derivation, parents);
    assert_eq!(relation.id, derive_relation_record_id(relation).unwrap());
    let relationships = service
        .symbol_relationships(
            receipt.generation,
            BTreeSet::from([owner.id]),
            vec![RelationFamily::Calls],
            Some(rootlight_query::RelationDirection::Outbound),
            0,
            10,
            0,
            &deadline(),
        )
        .unwrap();
    assert!(relationships.data.groups.iter().any(|group| {
        group
            .items
            .iter()
            .any(|row| row.symbol == target.id && row.source_refs.contains(&occurrence.source))
    }));
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![occurrence.source.clone()],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].bytes, b"isDef");
}

const WRITTEN_VALUE_ORIGINAL: &[u8] =
    include_bytes!("../../tests/fixtures/typescript_value_uses/annotation-tests.ts");

fn typescript_complete_original_value_probe(
    role: OccurrenceRole,
    start: u64,
    end: u64,
    name: &str,
    definition_start: u64,
    definition_end: u64,
) {
    assert_eq!(WRITTEN_VALUE_ORIGINAL.len(), 856);
    assert_eq!(
        WRITTEN_VALUE_ORIGINAL
            .windows(2)
            .filter(|bytes| *bytes == b"\r\n")
            .count(),
        31
    );
    assert_eq!(&WRITTEN_VALUE_ORIGINAL[160..177], b"validateTestSuite");
    assert_eq!(&WRITTEN_VALUE_ORIGINAL[490..495], b"suite");
    let fixture = TempDir::new().unwrap();
    fs::write(
        fixture.path().join("annotation-tests.ts"),
        WRITTEN_VALUE_ORIGINAL,
    )
    .unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let definition = |name: &str, start: u64, end: u64| {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .collect();
        assert_eq!(sites.len(), 1, "written local Definition {name}");
        let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
            panic!("written Definition resolves")
        };
        let entities: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.id == symbol)
            .collect();
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].language, "typescript");
        assert_eq!(entities[0].kind, EntityKind::Variable);
        assert_eq!(entities[0].canonical_name, name);
        assert_eq!(sites[0].source.repository(), receipt.repository);
        assert_eq!(sites[0].source.generation(), receipt.generation);
        assert_eq!(
            sites[0].source.content_hash(),
            content_hash(WRITTEN_VALUE_ORIGINAL)
        );
        symbol
    };
    let validator = definition("validateTestSuite", 160, 177);
    let suite = definition("suite", 490, 495);
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(validator)
                && edge.object == RelationEndpoint::Entity(suite))
    );
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == 589
                && site.source.span().end_byte() == 594)
    );
    for symbol in [validator, suite] {
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(symbol))
        );
    }
    let file = document
        .files
        .iter()
        .find(|file| file.language == "typescript")
        .unwrap();
    let full = rootlight_ir::SourceRef::new(
        receipt.repository,
        receipt.generation,
        rootlight_ir::SourceSpan::new(file.id, 0, 856).unwrap(),
        content_hash(WRITTEN_VALUE_ORIGINAL),
        None,
    );
    let full_read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![full],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(full_read.data.chunks.len(), 1);
    assert_eq!(full_read.data.chunks[0].bytes, WRITTEN_VALUE_ORIGINAL);
    let target = definition(name, definition_start, definition_end);
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == role
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
                && site.target == (OccurrenceTarget::Resolved { symbol: target })
        })
        .collect();
    assert_eq!(sites.len(), 1, "exact local {role:?} {name}@{start}..{end}");
    let site = sites[0];
    assert_eq!(site.source.repository(), receipt.repository);
    assert_eq!(site.source.generation(), receipt.generation);
    assert_eq!(
        site.source.content_hash(),
        content_hash(WRITTEN_VALUE_ORIGINAL)
    );
    assert_eq!(site.source.span().file(), file.id);
    assert_eq!(site.evidence.source.as_ref(), Some(&site.source));
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![site.source.clone()],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        read.data.chunks[0].bytes,
        &WRITTEN_VALUE_ORIGINAL[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()]
    );
}

#[test]
fn typescript_complete_original_callee_name_references_local_variable_without_callable_claim() {
    typescript_complete_original_value_probe(
        OccurrenceRole::Reference,
        538,
        555,
        "validateTestSuite",
        160,
        177,
    );
}

#[test]
fn typescript_complete_original_argument_reads_its_block_const_binding() {
    typescript_complete_original_value_probe(OccurrenceRole::Read, 556, 561, "suite", 490, 495);
}

#[test]
fn typescript_complete_original_native_value_use_context_is_reported() {
    let fixture = TempDir::new().unwrap();
    fs::write(
        fixture.path().join("annotation-tests.ts"),
        WRITTEN_VALUE_ORIGINAL,
    )
    .unwrap();
    let repository = derive_repository(b"typescript-value-context").id();
    let generation = GenerationId::from_bytes([67; 20]);
    let root = RepositoryRoot::open(repository, fixture.path()).unwrap();
    let snapshot = root
        .snapshot(
            &RelativePath::parse(Path::new("annotation-tests.ts")).unwrap(),
            65536,
        )
        .unwrap();
    let service = FirstSliceService::new(2).unwrap();
    let request = structural_analysis_request(
        repository,
        generation,
        &snapshot,
        false,
        "typescript",
        "utf-8",
        &service.analysis_limits,
    )
    .unwrap();
    let parsed = rootlight_adapter_sdk::execute_parse(
        service.structural_parsers["typescript"].as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let mut selected = BTreeSet::new();
    for (start, end) in [(160, 177), (490, 495), (538, 555), (556, 561)] {
        let matches: Vec<_> = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.span().start_byte() == start
                    && fact.span().end_byte() == end
                    && fact.kind() == rootlight_adapter_sdk::SyntaxFactKind::Occurrence
            })
            .collect();
        assert!(!matches.is_empty(), "native source witness {start}..{end}");
        for fact in matches {
            let mut current = Some(fact.local_id());
            for _ in 0..parsed.facts().len() {
                let Some(id) = current else { break };
                if !selected.insert(id) {
                    break;
                }
                current = parsed
                    .facts()
                    .iter()
                    .find(|fact| fact.local_id() == id)
                    .unwrap()
                    .parent();
            }
        }
    }
    let rows: Vec<_> = parsed.facts().iter().filter(|fact| selected.contains(&fact.local_id())).map(|fact| serde_json::json!({"local_id":fact.local_id(),"parent":fact.parent(),"kind":format!("{:?}",fact.kind()),"syntax":fact.syntax_kind().as_str(),"depth":fact.depth(),"start":fact.span().start_byte(),"end":fact.span().end_byte(),"text":std::str::from_utf8(&WRITTEN_VALUE_ORIGINAL[usize::try_from(fact.span().start_byte()).unwrap()..usize::try_from(fact.span().end_byte()).unwrap()]).unwrap()})).collect();
    println!(
        "{}",
        serde_json::json!({"schema":"typescript-complete-original-native-value-context/1","bytes":856,"coverage":format!("{:?}",parsed.report().coverage().status()),"facts":rows})
    );
}

fn const_value_document(raw: &[u8]) -> rootlight_ir::NormalizedIrDocument {
    let fixture = TempDir::new().unwrap();
    fs::write(fixture.path().join("written.ts"), raw).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.language == "typescript")
        .unwrap();
    let full = rootlight_ir::SourceRef::new(
        receipt.repository,
        receipt.generation,
        rootlight_ir::SourceSpan::new(file.id, 0, u64::try_from(raw.len()).unwrap()).unwrap(),
        content_hash(raw),
        None,
    );
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![full],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].bytes, raw);
    document.clone()
}

#[test]
fn typescript_const_value_reads_keep_lexical_reference_and_no_callable_target() {
    for source in [
        "const value = 1; const output = consume(value);",
        "const value = 1; if (true) { const output = consume(value); }",
        "// const value = ignored;\nconst value = 'value'; const output = consume(value);",
    ] {
        let document = const_value_document(source.as_bytes());
        let definition = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte()
                        == u64::try_from(source.rfind("const value =").unwrap() + 6).unwrap()
            })
            .unwrap();
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("const owns its source definition")
        };
        assert!(
            document
                .entities
                .iter()
                .any(|entity| entity.id == symbol && entity.kind == EntityKind::Variable)
        );
        let start = u64::try_from(source.rfind("value").unwrap()).unwrap();
        let mut ids = BTreeSet::new();
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let rows: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + 5
                        && site.target == (OccurrenceTarget::Resolved { symbol })
                })
                .collect();
            assert_eq!(rows.len(), 1, "{source} {role:?}");
            assert!(ids.insert(rows[0].id));
            assert_eq!(
                rows[0].source.content_hash(),
                content_hash(source.as_bytes())
            );
            assert!(document.relations.iter().any(|edge| edge.predicate
                == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(rows[0].id)
                && edge.object == RelationEndpoint::Entity(symbol)
                && edge.evidence.source.as_ref() == Some(&rows[0].source)));
        }
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(symbol))
        );
    }
}

#[test]
fn typescript_const_proof_refuses_rebinding_shadowing_and_unmodeled_value_positions() {
    for source in [
        "let value = 1; const output = consume(value);",
        "var value = 1; const output = consume(value);",
        "const value = 1; { const value = 2; const output = consume(value); }",
        "const value = 1; value = 2; const output = consume(value);",
        "const value = 1; value++; const output = consume(value);",
        "const value = 1; for (value of source) {} const output = consume(value);",
        "const value = 1; function other(value:unknown){} const output = consume(value);",
        "const value = 1; const output = (() => value);",
        "const value = 1; const output = receiver.consume(value);",
        "const value = 1; const output = consume?.(value);",
        "const value = 1; const output = consume({value});",
        "const value = 1; const output = consume(value.member);",
        "const value = 1; const output = consume(value[index]);",
        "const value = 1; eval('value = 2'); const output = consume(value);",
        r"const value = 1; const val\u0075e = 2; const output = consume(value);",
        "const value = 1; const output = consume(value, value = 2);",
        "const output = consume(value); const value = 1;",
        "const value = consume(value);",
        "{ const value = 1; } const output = consume(value);",
        "const value = 1, other = 2; const output = consume(value);",
        "const value: number = 1; const output = consume(value);",
        "const value = 1; const output = consume(value;",
    ] {
        let document = const_value_document(source.as_bytes());
        assert!(
            !document
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Read
                    && site.syntax_kind == "typescript.const_value_read.read"),
            "{source}"
        );
    }
}

#[test]
fn typescript_renamed_const_callee_and_argument_keep_variables_and_exact_relations() {
    let source = "const apply = factory; const sample = payload; const report = apply(sample);";
    let document = const_value_document(source.as_bytes());
    for (name, role) in [
        ("apply", OccurrenceRole::Reference),
        ("sample", OccurrenceRole::Read),
    ] {
        let definition_start = u64::try_from(source.find(name).unwrap()).unwrap();
        let use_start = u64::try_from(source.rfind(name).unwrap()).unwrap();
        let width = u64::try_from(name.len()).unwrap();
        let definition = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == definition_start
                    && site.source.span().end_byte() == definition_start + width
            })
            .unwrap();
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("const owns its exact definition")
        };
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(entity.kind, EntityKind::Variable);
        assert_eq!(entity.canonical_name, name);
        let uses: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == use_start
                    && site.source.span().end_byte() == use_start + width
                    && site.target == OccurrenceTarget::Resolved { symbol }
            })
            .collect();
        assert_eq!(uses.len(), 1, "{name} {role:?}");
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(uses[0].id)
                && edge.object == RelationEndpoint::Entity(symbol)
                && edge.evidence.source.as_ref() == Some(&uses[0].source)
        }));
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.object == RelationEndpoint::Entity(symbol)
        }));
    }
}

#[test]
fn typescript_complete_original_const_uses_preserve_four_physical_encodings_and_noop() {
    let text = std::str::from_utf8(WRITTEN_VALUE_ORIGINAL).unwrap();
    for encoding in [0, 1, 2, 3] {
        let (raw, bom, width) = match encoding {
            0 => (WRITTEN_VALUE_ORIGINAL.to_vec(), 0, 1),
            1 => (
                [b"\xef\xbb\xbf".as_slice(), WRITTEN_VALUE_ORIGINAL].concat(),
                3,
                1,
            ),
            2 | 3 => {
                let mut bytes = if encoding == 2 {
                    vec![0xff, 0xfe]
                } else {
                    vec![0xfe, 0xff]
                };
                for unit in text.encode_utf16() {
                    bytes.extend(if encoding == 2 {
                        unit.to_le_bytes()
                    } else {
                        unit.to_be_bytes()
                    });
                }
                (bytes, 2, 2)
            }
            _ => unreachable!(),
        };
        let fixture = TempDir::new().unwrap();
        fs::write(fixture.path().join("original.ts"), &raw).unwrap();
        let mut service = FirstSliceService::new(2).unwrap();
        let first = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        let document = service
            .loaded_generation_snapshot(first.generation)
            .unwrap()
            .document()
            .clone();
        for (start, end, definition_start, definition_end) in
            [(538, 555, 160, 177), (556, 561, 490, 495)]
        {
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source.span().start_byte() == bom + width * definition_start
                        && site.source.span().end_byte() == bom + width * definition_end
                })
                .collect();
            assert_eq!(definitions.len(), 1, "encoding {encoding}");
            let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
                panic!("definition resolves")
            };
            for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
                let rows: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == role
                            && site.source.span().start_byte() == bom + width * start
                            && site.source.span().end_byte() == bom + width * end
                            && site.target == (OccurrenceTarget::Resolved { symbol })
                    })
                    .collect();
                assert_eq!(rows.len(), 1, "encoding {encoding} {role:?}");
                assert_eq!(rows[0].source.content_hash(), content_hash(&raw));
                assert_eq!(rows[0].source.repository(), first.repository);
                assert_eq!(rows[0].source.generation(), first.generation);
                let read = service
                    .source_read_with_options_and_budget(
                        first.generation,
                        vec![rows[0].source.clone()],
                        SourceReadOptions::new()
                            .with_context_lines_before(0)
                            .with_context_lines_after(0)
                            .with_encoding(SourceEncoding::Bytes),
                        FirstSliceBudget::default(),
                        &deadline(),
                    )
                    .unwrap();
                assert_eq!(
                    read.data.chunks[0].bytes,
                    raw[usize::try_from(bom + width * start).unwrap()
                        ..usize::try_from(bom + width * end).unwrap()]
                );
            }
        }
        let second = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        assert_eq!(second.generation, first.generation);
        assert_eq!(
            service
                .loaded_generation_snapshot(second.generation)
                .unwrap()
                .document(),
            &document
        );
    }
}

const VUE_CALLBACK_SOURCE: &[u8] = include_bytes!(
    "../../../rootlight-adapter-treesitter/tests/fixtures/vue_direct_calls/codegen.spec.ts"
);

fn assert_site_owned_typescript_call(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    document: &rootlight_ir::NormalizedIrDocument,
    site: &rootlight_ir::OccurrenceRecord,
    target: SymbolId,
) {
    let edges: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source)
        })
        .collect();
    assert_eq!(edges.len(), 1);
    let edge = edges[0];
    assert_eq!(edge.subject, RelationEndpoint::Occurrence(site.id));
    assert_eq!(edge.object, RelationEndpoint::Entity(target));
    assert_eq!(edge.provenance, site.provenance);
    let mut parents = [FactRef::Fact(site.id), FactRef::Entity(target)];
    parents.sort_unstable();
    assert_eq!(edge.evidence.derivation, parents);
    assert_eq!(edge.id, derive_relation_record_id(edge).unwrap());
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.domain == rootlight_ir::FactDomain::Relations
            && gap.detail == "typescript-direct-module-call-caller-unavailable"
            && gap.source == site.source
    }));

    let explain = service
        .symbol_explain(receipt.generation, target, &deadline())
        .unwrap();
    assert!(explain.data.execution.is_complete());
    assert_eq!(explain.data.entity.id, target);
    assert_eq!(explain.data.entity.kind, EntityKind::Function);
    assert!(explain.data.occurrences.iter().any(|row| row == site));
    assert_eq!(
        explain.data.relations.len(),
        explain.data.relation_endpoints.len()
    );
    let index = explain
        .data
        .relations
        .iter()
        .position(|row| row.id == edge.id)
        .expect("callee explanation retains the exact site-owned Calls edge");
    assert_eq!(&explain.data.relations[index], edge);
    let context = &explain.data.relation_endpoints[index];
    assert_eq!(context.relation, edge.id);
    assert_eq!(context.subject, site.enclosing);
    assert_eq!(context.object, Some(target));

    let call_count = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.object == RelationEndpoint::Entity(target)
        })
        .count();
    assert!((1..=500).contains(&call_count));
    let relationships = service
        .symbol_relationships(
            receipt.generation,
            BTreeSet::from([target]),
            vec![RelationFamily::CalledBy],
            Some(rootlight_query::RelationDirection::Inbound),
            0,
            call_count,
            0,
            &deadline(),
        )
        .unwrap();
    assert!(relationships.data.execution.is_complete());
    assert_eq!(relationships.data.next_page_offset, None);
    let items: Vec<_> = relationships
        .data
        .groups
        .iter()
        .flat_map(|group| &group.items)
        .filter(|row| row.source_refs.contains(&site.source))
        .collect();
    if let Some(enclosing) = site.enclosing {
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].symbol, enclosing);
    } else {
        assert!(items.is_empty());
    }
}

fn vue_callback_site_start(raw: &[u8]) -> u64 {
    let context = b"it('generate directive',";
    let begin = raw
        .windows(context.len())
        .position(|part| part == context)
        .unwrap();
    let name = b"assertCodegen(";
    u64::try_from(
        begin
            + raw[begin..]
                .windows(name.len())
                .position(|part| part == name)
                .unwrap(),
    )
    .unwrap()
}

fn check_vue_callback_site(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    raw: &[u8],
    resolved: bool,
) -> SymbolId {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let targets: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| {
            entity.language == "typescript"
                && entity.kind == EntityKind::Function
                && entity.canonical_name == "assertCodegen"
        })
        .collect();
    assert_eq!(targets.len(), 1);
    let target = targets[0];
    let start = vue_callback_site_start(raw);
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == start + 13
        })
        .collect();
    assert_eq!(sites.len(), 1);
    let site = sites[0];
    assert_eq!(site.source.repository(), receipt.repository);
    assert_eq!(site.source.generation(), receipt.generation);
    assert_eq!(site.source.content_hash(), content_hash(raw));
    if resolved {
        assert_eq!(site.syntax_kind, "typescript.direct_module_call_site.call");
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: target.id }
        );
        assert_site_owned_typescript_call(service, receipt, document, site, target.id);
    } else {
        assert!(!matches!(
            site.syntax_kind.as_str(),
            "typescript.direct_module_call.call" | "typescript.direct_module_call_site.call"
        ));
        assert!(
            !matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbol == target.id)
        );
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source)
        }));
        assert!(!document.skipped_regions.iter().any(|gap| {
            gap.domain == rootlight_ir::FactDomain::Relations
                && gap.detail == "typescript-direct-module-call-caller-unavailable"
                && gap.source == site.source
        }));
    }
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .count(),
        1
    );
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![site.source.clone()],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].bytes, b"assertCodegen");
    let file = document
        .files
        .iter()
        .find(|file| file.id == site.file)
        .unwrap();
    let full = SourceRef::new(
        receipt.repository,
        receipt.generation,
        SourceSpan::new(file.id, 0, u64::try_from(raw.len()).unwrap()).unwrap(),
        content_hash(raw),
        None,
    );
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![full],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].bytes, raw);
    target.id
}

#[test]
fn vue_callback_callee_survives_noop_edit_invalidation_restore_and_durable_reopen() {
    assert_eq!(VUE_CALLBACK_SOURCE.len(), 28508);
    assert_eq!(&VUE_CALLBACK_SOURCE[1131..1144], b"assertCodegen");
    let fixture = TempDir::new().unwrap();
    let source_path = fixture.path().join("codegen.spec.ts");
    fs::write(&source_path, VUE_CALLBACK_SOURCE).unwrap();
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    // Keep the historical snapshots inspected after durable reopen.
    let policy = FirstSliceStoragePolicy::resolve_user_config(
        Some("version = \"1.3\"\n[storage]\nretained_generations = 6\n"),
        6,
    )
    .unwrap();
    assert_eq!(policy.retained_generations(), 6);
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let symbol = check_vue_callback_site(&service, &first, VUE_CALLBACK_SOURCE, true);
    let noop = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_eq!(noop.generation, first.generation);
    assert_eq!(
        check_vue_callback_site(&service, &noop, VUE_CALLBACK_SOURCE, true),
        symbol
    );
    let neutral = [
        VUE_CALLBACK_SOURCE,
        b"\r\n// neutral written-source edit\r\n",
    ]
    .concat();
    fs::write(&source_path, &neutral).unwrap();
    let edited = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(
        check_vue_callback_site(&service, &edited, &neutral, true),
        symbol
    );
    let needle = "it('generate directive', () => {";
    let changed = std::str::from_utf8(VUE_CALLBACK_SOURCE).unwrap().replacen(
        needle,
        "it('generate directive', (assertCodegen) => {",
        1,
    );
    assert_ne!(changed.as_bytes(), VUE_CALLBACK_SOURCE);
    fs::write(&source_path, changed.as_bytes()).unwrap();
    let invalidated = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_ne!(invalidated.generation, edited.generation);
    check_vue_callback_site(&service, &invalidated, changed.as_bytes(), false);
    fs::write(&source_path, VUE_CALLBACK_SOURCE).unwrap();
    let restored = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_ne!(restored.generation, invalidated.generation);
    assert_eq!(
        check_vue_callback_site(&service, &restored, VUE_CALLBACK_SOURCE, true),
        symbol
    );
    check_vue_callback_site(&service, &first, VUE_CALLBACK_SOURCE, true);
    drop(service);
    let reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    assert_eq!(
        check_vue_callback_site(&reopened, &restored, VUE_CALLBACK_SOURCE, true),
        symbol
    );
    check_vue_callback_site(&reopened, &invalidated, changed.as_bytes(), false);
    check_vue_callback_site(&reopened, &first, VUE_CALLBACK_SOURCE, true);
}

#[test]
fn typescript_immediately_invoked_functions_use_the_written_body() {
    let cases = [
        (
            "direct.js",
            "const one = (function () { return 1; })();\nconst two = ((function named() { return 2; }))();\nconst choice = (flag ? () => 3 : () => 4)();\n(() => 10)();\n(() => 11)();",
            &[
                (
                    "(function () { return 1; })",
                    "function () { return 1; }",
                    "<anonymous>",
                ),
                (
                    "((function named() { return 2; }))",
                    "function named() { return 2; }",
                    "named",
                ),
                ("(() => 10)", "() => 10", "<anonymous>"),
                ("(() => 11)", "() => 11", "<anonymous>"),
            ][..],
            "(flag ? () => 3 : () => 4)",
        ),
        (
            "direct.ts",
            "const first = ((/* bound */ (value: number) => value + 1))(2);\nconst second = (() => () => 3)();\nconst choice = (flag ? () => 4 : () => 5)();",
            &[
                (
                    "((/* bound */ (value: number) => value + 1))",
                    "(value: number) => value + 1",
                    "<anonymous>",
                ),
                ("(() => () => 3)", "() => () => 3", "<anonymous>"),
            ][..],
            "(flag ? () => 4 : () => 5)",
        ),
    ];
    let fixture = TempDir::new().unwrap();
    for (path, raw, _, _) in cases {
        fs::write(fixture.path().join(path), raw).unwrap();
    }
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    for (path, raw, expected, uncertain) in cases {
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        let site = |text: &str| {
            let start = u64::try_from(raw.find(text).unwrap()).unwrap();
            let end = start + u64::try_from(text.len()).unwrap();
            SourceSpan::new(file.id, start, end).unwrap()
        };
        let call = |text| {
            let span = site(text);
            let mut matches = document
                .occurrences
                .iter()
                .filter(|row| row.role == OccurrenceRole::CallSite && row.source.span() == span);
            let row = matches.next().expect("the full callee has a CallSite");
            assert!(matches.next().is_none(), "{text}");
            row
        };
        for (callee, body, name) in expected {
            let call = call(callee);
            let OccurrenceTarget::Resolved { symbol } = call.target else {
                panic!("the native expression supplies the call target: {callee}");
            };
            let target = document.entities.iter().find(|e| e.id == symbol).unwrap();
            assert_eq!(target.canonical_name, *name);
            assert_eq!(target.evidence.source.as_ref().unwrap().span(), site(body));
            assert_site_owned_typescript_call(&service, &receipt, document, call, symbol);
        }
        assert!(!matches!(
            call(uncertain).target,
            OccurrenceTarget::Resolved { .. }
        ));
    }
}

#[test]
fn typescript_site_calls_keep_module_and_variable_contexts_without_function_callers() {
    let original = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_calls/vue-util.ts"
    );
    let appended = b"\n\nisDef(undefined)\nconst result = isDef(undefined)\n";
    let raw = [original.as_slice(), appended].concat();
    let fixture = TempDir::new().unwrap();
    fs::write(fixture.path().join("util.ts"), &raw).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document().clone();
    let targets: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| {
            entity.language == "typescript"
                && entity.kind == EntityKind::Function
                && entity.canonical_name == "isDef"
        })
        .collect();
    assert_eq!(targets.len(), 1);
    let target = targets[0].id;
    let file = document
        .files
        .iter()
        .find(|file| file.path == "util.ts")
        .unwrap();
    let starts: Vec<_> = appended
        .windows(b"isDef(".len())
        .enumerate()
        .filter_map(|(start, value)| (value == b"isDef(").then_some(start))
        .collect();
    assert_eq!(starts.len(), 2);
    for (index, relative_start) in starts.into_iter().enumerate() {
        let start = u64::try_from(original.len() + relative_start).unwrap();
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.file == file.id
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 5
            })
            .collect();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        assert_eq!(site.syntax_kind, "typescript.direct_module_call_site.call");
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
        assert_eq!(site.source.repository(), receipt.repository);
        assert_eq!(site.source.generation(), receipt.generation);
        assert_eq!(site.source.content_hash(), content_hash(&raw));
        assert_eq!(site.evidence.source.as_ref(), Some(&site.source));
        let enclosing = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .expect("the call retains its actual materialized context");
        if index == 0 {
            assert_eq!(enclosing.kind, EntityKind::Module);
        } else {
            assert_eq!(enclosing.kind, EntityKind::Variable);
            assert_eq!(enclosing.canonical_name, "result");
        }
        assert_site_owned_typescript_call(&service, &receipt, &document, site, target);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![site.source.clone()],
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0)
                    .with_encoding(SourceEncoding::Bytes),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].bytes, b"isDef");
    }
    let noop = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_eq!(noop.generation, receipt.generation);
    assert_eq!(
        service
            .loaded_generation_snapshot(noop.generation)
            .unwrap()
            .document(),
        &document
    );
}

#[test]
fn typescript_direct_constructor_survives_deep_with_only_a_site_owned_call() {
    const SOURCE: &str = concat!(
        "export class LocalBox {}\n",
        "export function instantiate() { return new LocalBox(); }\n",
    );
    let inputs = [
        ("local.ts", SOURCE, "LocalBox"),
        (
            "written.ts",
            concat!(
                "export class WrittenBox {}\n",
                "WrittenBox = replacement;\n",
                "export const written = new WrittenBox();\n",
            ),
            "WrittenBox",
        ),
        (
            "shadowed.ts",
            concat!(
                "export class ShadowedBox {}\n",
                "export function shadow(ShadowedBox: any) { return new ShadowedBox(); }\n",
            ),
            "ShadowedBox",
        ),
        (
            "outside.ts",
            "class ScriptBox {}\nconst outside = new ScriptBox();\n",
            "ScriptBox",
        ),
        (
            "imported.ts",
            "import { LocalBox } from './local';\nexport const imported = new LocalBox();\n",
            "LocalBox",
        ),
    ];
    let fixture = durable_test_tempdir();
    for (path, source, _) in inputs {
        fs::write(fixture.path().join(path), source).unwrap();
    }
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(member_calls::source_project(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.ends_with("-fallback")),
        "TypeScript project analysis must complete without fallback"
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let class = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "LocalBox")
        .unwrap();
    assert!(
        document.provenance.iter().any(|producer| {
            producer.id == class.provenance
                && producer.rule.as_deref() == Some("rootlight.project-structural.v1")
        }),
        "the target is the current Deep project Class"
    );
    let definition_start = u64::try_from(SOURCE.find("LocalBox").unwrap()).unwrap();
    let definitions = document
        .occurrences
        .iter()
        .filter(|row| {
            row.role == OccurrenceRole::Definition
                && row.target == (OccurrenceTarget::Resolved { symbol: class.id })
        })
        .collect::<Vec<_>>();
    let [definition] = definitions.as_slice() else {
        panic!("one exact authored Class Definition: {definitions:?}");
    };
    assert_eq!(
        definition.syntax_kind,
        "typescript.type_identifier.definition"
    );
    assert_eq!(definition.source.span().start_byte(), definition_start);
    assert_eq!(definition.source.span().end_byte(), definition_start + 8);

    for (path, source, callee) in inputs {
        let (file, start, end) = {
            let file = document
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap();
            let start = source.find("new ").unwrap() + 4;
            let end = start + callee.len();
            assert_eq!(&source[start..end], callee);
            (
                file.id,
                u64::try_from(start).unwrap(),
                u64::try_from(end).unwrap(),
            )
        };
        let span = SourceSpan::new(file, start, end).unwrap();
        let sites = document
            .occurrences
            .iter()
            .filter(|row| row.role == OccurrenceRole::CallSite && row.source.span() == span)
            .collect::<Vec<_>>();
        let [site] = sites.as_slice() else {
            panic!("one exact constructor site in {path}: {sites:?}");
        };
        assert_eq!(site.source.repository(), receipt.repository);
        assert_eq!(site.source.generation(), receipt.generation);
        assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
        let edges = document
            .relations
            .iter()
            .filter(|row| {
                row.predicate == RelationPredicate::Calls
                    && row.evidence.source.as_ref() == Some(&site.source)
            })
            .collect::<Vec<_>>();
        if path != "local.ts" {
            assert_eq!(
                site.syntax_kind, "typescript.unproved_constructor.call",
                "{path}"
            );
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                "{path}"
            );
            assert!(edges.is_empty(), "{path}");
            continue;
        }
        assert_eq!(
            site.syntax_kind,
            "typescript.direct_module_constructor.call"
        );
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: class.id });
        assert_eq!(site.source.span().file(), definition.source.span().file());
        let context = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        assert_eq!(context.kind, EntityKind::Function);
        assert_eq!(context.canonical_name, "instantiate");
        let [edge] = edges.as_slice() else {
            panic!("one occurrence-owned Class Calls edge: {edges:?}");
        };
        assert_eq!(edge.subject, RelationEndpoint::Occurrence(site.id));
        assert_eq!(edge.object, RelationEndpoint::Entity(class.id));
        assert_eq!(edge.provenance, site.provenance);
        let mut parents = [FactRef::Fact(site.id), FactRef::Entity(class.id)];
        parents.sort_unstable();
        assert_eq!(edge.evidence.derivation, parents);
        assert_eq!(edge.id, derive_relation_record_id(edge).unwrap());
        assert!(!document.skipped_regions.iter().any(|gap| {
            gap.domain == rootlight_ir::FactDomain::Relations
                && gap.detail == "typescript-direct-module-constructor-binding-unavailable"
                && gap.source == site.source
        }));
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                vec![site.source.clone()],
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0)
                    .with_encoding(SourceEncoding::Bytes),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 1);
        assert_eq!(read.data.chunks[0].bytes, b"LocalBox");
    }
    drop(snapshot);
    assert_eq!(
        service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
            .generation,
        receipt.generation
    );
}

#[test]
fn typescript_module_function_constructor_survives_deep_edit_and_restore() {
    const SOURCE: &str = concat!(
        "export function Build(value: number) { return { value }; }\n",
        "export async function Async(value: number) { return value; }\n",
        "export function* Generator() {}\n",
        "export function Rebound() {}\n",
        "Rebound = replacement;\n",
        "export class Box {}\n",
        "export function useBuild() { return new Build(1); }\n",
        "export const direct = Build(2);\n",
        "export const ordinary = new Box();\n",
        "export const asynchronous = new Async(3);\n",
        "export const generator = new Generator();\n",
        "export const rebound = new Rebound();\n",
    );
    let fixture = durable_test_tempdir();
    let path = fixture.path().join("constructors.ts");
    let source = [SOURCE, "export const lifecycle = new Build(4);\n"].concat();
    fs::write(&path, &source).unwrap();
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(member_calls::source_project(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    let check = |service: &FirstSliceService,
                 receipt: &FirstSliceIndexReceipt,
                 source: &str,
                 active: bool| {
        assert!(
            receipt
                .diagnostics
                .iter()
                .all(|item| !item.code.ends_with("-fallback")),
            "TypeScript project analysis must complete without fallback"
        );
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = &document.files[0];
        assert_eq!(file.content_hash, content_hash(source.as_bytes()));
        let site = |expression: &str, skip: usize, name: &str| {
            let start = source.find(expression).unwrap() + skip;
            let span = SourceSpan::new(
                file.id,
                start.try_into().unwrap(),
                (start + name.len()).try_into().unwrap(),
            )
            .unwrap();
            document
                .occurrences
                .iter()
                .find(|row| row.role == OccurrenceRole::CallSite && row.source.span() == span)
                .unwrap()
        };
        let build = document
            .entities
            .iter()
            .find(|row| row.kind == EntityKind::Function && row.canonical_name == "Build")
            .unwrap();
        assert!(
            document
                .provenance
                .iter()
                .any(|row| row.id == build.provenance
                    && row.rule.as_deref() == Some("rootlight.project-structural.v1"))
        );
        let definition = document
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::Definition
                    && row.target == (OccurrenceTarget::Resolved { symbol: build.id })
            })
            .unwrap();
        assert_eq!(definition.syntax_kind, "typescript.identifier.definition");
        assert_eq!(
            definition.source.span().start_byte(),
            u64::try_from(source.find("Build").unwrap()).unwrap()
        );
        let positive = site("new Build(1)", 4, "Build");
        assert_eq!(
            positive.syntax_kind,
            "typescript.direct_module_function_constructor.call"
        );
        assert_eq!(
            positive.target,
            OccurrenceTarget::Resolved { symbol: build.id }
        );
        assert_site_owned_typescript_call(service, receipt, document, positive, build.id);
        let direct = site("Build(2)", 0, "Build");
        assert_eq!(
            direct.syntax_kind,
            "typescript.direct_module_call_site.call"
        );
        assert_eq!(
            direct.target,
            OccurrenceTarget::Resolved { symbol: build.id }
        );
        let class = site("new Box()", 4, "Box");
        let class_target = document
            .entities
            .iter()
            .find(|row| row.kind == EntityKind::Class && row.canonical_name == "Box")
            .unwrap();
        assert_eq!(
            class.syntax_kind,
            "typescript.direct_module_constructor.call"
        );
        assert_eq!(
            class.target,
            OccurrenceTarget::Resolved {
                symbol: class_target.id
            }
        );
        let (expression, selected) = if active {
            ("new Build(4)", "Build")
        } else {
            ("new Async(4)", "Async")
        };
        let selected = site(expression, 4, selected);
        if active {
            assert_eq!(
                selected.syntax_kind,
                "typescript.direct_module_function_constructor.call"
            );
            assert_eq!(
                selected.target,
                OccurrenceTarget::Resolved { symbol: build.id }
            );
            assert_site_owned_typescript_call(service, receipt, document, selected, build.id);
        } else {
            assert_eq!(selected.syntax_kind, "typescript.unproved_constructor.call");
            assert!(matches!(
                selected.target,
                OccurrenceTarget::Unresolved { .. }
            ));
            assert!(document.relations.iter().all(|edge| {
                edge.predicate != RelationPredicate::Calls
                    || edge.evidence.source.as_ref() != Some(&selected.source)
            }));
        }
        for (expression, name) in [
            ("new Async(3)", "Async"),
            ("new Generator()", "Generator"),
            ("new Rebound()", "Rebound"),
        ] {
            let unresolved = site(expression, 4, name);
            assert_eq!(
                unresolved.syntax_kind,
                "typescript.unproved_constructor.call"
            );
            assert!(matches!(
                unresolved.target,
                OccurrenceTarget::Unresolved { .. }
            ));
            assert!(document.relations.iter().all(|edge| {
                edge.predicate != RelationPredicate::Calls
                    || edge.evidence.source.as_ref() != Some(&unresolved.source)
            }));
        }
    };
    let index = |service: &mut FirstSliceService| {
        service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
    };
    let first = index(&mut service);
    check(&service, &first, &source, true);
    assert_eq!(index(&mut service).generation, first.generation);
    let edited_source = source.replacen("new Build(4)", "new Async(4)", 1);
    assert_eq!(edited_source.len(), source.len());
    fs::write(&path, &edited_source).unwrap();
    let edited = index(&mut service);
    assert_ne!(edited.generation, first.generation);
    check(&service, &edited, &edited_source, false);
    fs::write(&path, &source).unwrap();
    let restored = index(&mut service);
    check(&service, &restored, &source, true);
    assert_eq!(index(&mut service).generation, restored.generation);
}

#[test]
fn typescript_block_constructors_survive_deep_with_exact_site_edges() {
    let temp = durable_test_tempdir();
    let path = temp.path().join("factory.ts");
    let original = concat!(
        "export const factory = () => { class Local<T> {} return new Local<number>(); };\n",
        "export function build() { function Product() {} return new Product(); }\n",
        "export const bad = () => { class Rebound {} Rebound = other; return new Rebound(); };\n",
    );
    fs::write(&path, original).unwrap();
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(member_calls::source_project(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(temp.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback")),
        "TypeScript project analysis must complete without fallback"
    );
    let generation = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let doc = generation.document();
    for (name, kind, label) in [
        (
            "Local",
            EntityKind::Class,
            "typescript.direct_block_constructor.call",
        ),
        (
            "Product",
            EntityKind::Function,
            "typescript.direct_block_function_constructor.call",
        ),
    ] {
        let at = original.find(&format!("new {name}")).unwrap() + 4;
        let sites = doc
            .occurrences
            .iter()
            .filter(|row| {
                row.role == OccurrenceRole::CallSite && row.source.span().start_byte() == at as u64
            })
            .collect::<Vec<_>>();
        let [site] = sites.as_slice() else {
            panic!("one call at {at}")
        };
        assert_eq!(site.syntax_kind, label);
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("the visible constructor resolves")
        };
        let entity = doc.entities.iter().find(|row| row.id == symbol).unwrap();
        assert_eq!(entity.kind, kind);
        assert_eq!(entity.canonical_name, name);
        let edges = doc
            .relations
            .iter()
            .filter(|row| {
                row.predicate == RelationPredicate::Calls
                    && row.evidence.source.as_ref() == Some(&site.source)
            })
            .collect::<Vec<_>>();
        let [edge] = edges.as_slice() else {
            panic!("one exact construction edge at {at}")
        };
        assert_eq!(edge.subject, RelationEndpoint::Occurrence(site.id));
        assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
    }
    let at = original.find("new Rebound").unwrap() + 4;
    let invalid = doc
        .occurrences
        .iter()
        .find(|row| {
            row.role == OccurrenceRole::CallSite && row.source.span().start_byte() == at as u64
        })
        .unwrap();
    assert!(matches!(
        invalid.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(
        doc.relations
            .iter()
            .all(|row| row.predicate != RelationPredicate::Calls
                || row.evidence.source.as_ref() != Some(&invalid.source))
    );
}

fn source_call_fixture(source: &str) -> (NormalizedIrDocument, NormalizedIrDocument) {
    let (native, _) = structural_refinement_fixture("ts", source);
    let file = native.files[0].clone();
    let inputs = [FirstSliceProjectInput {
        file: file.id,
        path: &file.path,
        content_hash: file.content_hash,
        source: source.as_bytes(),
        generated: false,
        origins: &[],
    }];
    let output = super::typescript_computed_methods::source_project()
        .analyze(
            FirstSliceProjectAnalysisRequest {
                repository: native.repository,
                generation: native.generation,
                language: "typescript",
                build_context: first_slice_build_context(),
                context_manifest: b"supplemental-method-call-fixture",
                inputs: &inputs,
                typescript_routes: None,
            },
            &deadline(),
        )
        .unwrap();
    let project = output.into_parts().0.remove(0);
    (native, project)
}

fn supplemental_call_fixture(source: &str) -> (NormalizedIrDocument, NormalizedIrDocument) {
    let (native, project) = source_call_fixture(source);
    let mut analysis = FirstSliceProjectAnalysis::new(project.clone(), true);
    // This production merge creates the callable-owned counterpart of a site edge.
    analysis
        .append_supplemental_relations(project, true)
        .unwrap();
    let project = analysis.into_parts().0.remove(0);
    rootlight_ir::validate_ir_document(
        &project,
        &rootlight_ir::IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    (native, project)
}

fn supplemental_method_call_fixture(
    variable_initializer: bool,
) -> (NormalizedIrDocument, NormalizedIrDocument) {
    let source = concat!(
        "export function target() {}\n",
        "export const outer = {\n",
        "  run() {\n",
        "    const inner = {\n",
        "      enter() { return target(); },\n",
        "      other() {}\n",
        "    };\n",
        "    return inner;\n",
        "  }\n",
        "};\n",
    );
    let source = if variable_initializer {
        source.replace("return target();", "const local = target(); return local;")
    } else {
        source.to_owned()
    };
    let (native, project) = supplemental_call_fixture(&source);
    let site = project
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::CallSite)
        .unwrap();
    let owner = site.enclosing.unwrap();
    assert!(project.entities.iter().any(|entity| entity.id == owner
        && entity.kind == EntityKind::Method
        && entity.canonical_name == "enter"));
    let edges = project
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 2);
    assert!(
        edges
            .iter()
            .any(|edge| edge.subject == RelationEndpoint::Occurrence(site.id))
    );
    assert!(
        edges
            .iter()
            .any(|edge| edge.subject == RelationEndpoint::Entity(owner))
    );
    assert!(
        edges
            .iter()
            .all(|edge| edge.confidence.get() == 800 && edge.provenance == site.provenance)
    );
    assert_eq!(site.confidence.get(), 800);
    let native_site = native
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::CallSite)
        .unwrap();
    assert_eq!(
        native_site.syntax_kind,
        "typescript.direct_module_call_site.call"
    );
    assert!(
        native
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Occurrence(native_site.id))
    );
    (native, project)
}

#[test]
fn native_calls_keep_supplemental_method_owners_and_project_confidence() {
    let (native, mut project) = supplemental_method_call_fixture(false);
    let unchanged = project.clone();
    crate::refinement::retain_typescript_calls_for_test(
        &mut project,
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    assert_eq!(
        project, unchanged,
        "agreed project sites and both edge ownership shapes stay byte-for-byte unchanged"
    );
}

#[test]
fn native_calls_keep_supplemental_method_owners_in_variable_initializers() {
    let (native, mut project) = supplemental_method_call_fixture(true);
    let site = native
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::CallSite)
        .unwrap();
    let context = native
        .entities
        .iter()
        .find(|entity| Some(entity.id) == site.enclosing)
        .unwrap();
    assert_eq!(
        context.kind,
        EntityKind::Variable,
        "the native proof retains its narrower initializer context"
    );
    let unchanged = project.clone();
    crate::refinement::retain_typescript_calls_for_test(
        &mut project,
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    assert_eq!(project, unchanged);
}

#[test]
fn native_calls_reject_forged_supplemental_method_owners_atomically() {
    let (native, original) = supplemental_method_call_fixture(true);
    for mutation in 0..9 {
        let mut project = original.clone();
        let site_index = project
            .occurrences
            .iter()
            .position(|site| site.role == OccurrenceRole::CallSite)
            .unwrap();
        let owner = project.occurrences[site_index].enclosing.unwrap();
        let edge_index = project
            .relations
            .iter()
            .position(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.subject == RelationEndpoint::Entity(owner)
            })
            .unwrap();
        match mutation {
            0 | 1 => {
                let name = if mutation == 0 { "other" } else { "run" };
                let wrong = project
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Method && entity.canonical_name == name
                    })
                    .unwrap();
                if mutation == 1 {
                    let full = wrong.evidence.source.as_ref().unwrap().span();
                    let site = project.occurrences[site_index].source.span();
                    assert!(
                        full.start_byte() < site.start_byte() && full.end_byte() > site.end_byte()
                    );
                }
                project.relations[edge_index].subject = RelationEndpoint::Entity(wrong.id);
            }
            2 => {
                project.relations[edge_index].subject = RelationEndpoint::Entity(
                    project
                        .entities
                        .iter()
                        .find(|entity| entity.kind == EntityKind::Namespace)
                        .unwrap()
                        .id,
                );
            }
            3 => {
                project.relations[edge_index].provenance = native.files[0].provenance;
                project.provenance.push(
                    native
                        .provenance
                        .iter()
                        .find(|producer| producer.id == native.files[0].provenance)
                        .unwrap()
                        .clone(),
                );
            }
            4 => {
                project.relations[edge_index].object = RelationEndpoint::Entity(owner);
            }
            5..=7 => {
                let old = project.occurrences[site_index].id;
                let site = &mut project.occurrences[site_index];
                if mutation == 5 {
                    site.confidence = rootlight_ir::Confidence::new(900).unwrap();
                } else if mutation == 6 {
                    site.target = OccurrenceTarget::Unresolved {
                        text_hash: site.syntactic_text_hash,
                    };
                } else {
                    site.enclosing = None;
                }
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
                let new = site.id;
                for edge in &mut project.relations {
                    if edge.subject == RelationEndpoint::Occurrence(old) {
                        edge.subject = RelationEndpoint::Occurrence(new);
                    }
                    if mutation == 5 && edge.evidence.source.as_ref() == Some(&site.source) {
                        edge.confidence = site.confidence;
                    }
                    edge.id = derive_relation_record_id(edge).unwrap();
                }
            }
            8 => {
                let wrong = project
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Variable && entity.canonical_name == "inner"
                    })
                    .unwrap();
                let full = wrong.evidence.source.as_ref().unwrap().span();
                let source = project.occurrences[site_index].source.span();
                assert!(
                    full.start_byte() < source.start_byte() && full.end_byte() > source.end_byte()
                );
                project.relations[edge_index].subject = RelationEndpoint::Entity(wrong.id);
            }
            _ => unreachable!(),
        }
        project.relations[edge_index].id =
            derive_relation_record_id(&project.relations[edge_index]).unwrap();
        let unchanged = project.clone();
        assert!(
            crate::refinement::retain_typescript_calls_for_test(
                &mut project,
                std::slice::from_ref(&native),
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            )
            .is_err(),
            "mutation {mutation}"
        );
        assert_eq!(
            project, unchanged,
            "mutation {mutation} leaves no partial admission"
        );
    }
}

fn callback_call_fixture(nested_function: bool) -> (NormalizedIrDocument, NormalizedIrDocument) {
    let source = if nested_function {
        concat!(
            "export function target() {}\n",
            "export function outer(values: any[]) {\n",
            "  function inner() { values.forEach(function (value) { target(); target(); }); }\n",
            "  return inner;\n",
            "}\n",
        )
    } else {
        "export function target(values: any[]) { values.forEach(value => target(values)); }\n"
    };
    let (native, project) = source_call_fixture(source);
    let site = native
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == "typescript.direct_module_call_site.call")
        .unwrap();
    let current = project
        .occurrences
        .iter()
        .find(|current| {
            current.role == OccurrenceRole::CallSite && current.source.span() == site.source.span()
        })
        .unwrap();
    let owner = current.enclosing.unwrap();
    let written = if nested_function {
        "function (value) { target(); target(); }"
    } else {
        "value => target(values)"
    };
    let lo = u64::try_from(source.find(written).unwrap()).unwrap();
    let hi = lo + u64::try_from(written.len()).unwrap();
    let entity = project
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(entity.kind, EntityKind::Closure);
    assert_eq!(entity.canonical_name, "<anonymous>");
    assert!(entity.flags.contains(&rootlight_ir::EntityFlag::Synthetic));
    let extent = entity.evidence.source.as_ref().unwrap();
    assert_eq!(extent.content_hash(), current.source.content_hash());
    assert_eq!(
        (extent.span().start_byte(), extent.span().end_byte()),
        (lo, hi)
    );
    assert_eq!(current.confidence.get(), 800);
    assert!(!project.skipped_regions.iter().any(|gap| {
        gap.source == current.source && gap.detail == "typescript-callable-owner-unmaterialized"
    }));
    let OccurrenceTarget::Resolved { symbol: target } = current.target else {
        panic!("the direct call keeps its proven callee");
    };
    assert_eq!(
        project
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Occurrence(current.id)
                && edge.object == RelationEndpoint::Entity(target)
                && edge.evidence.source.as_ref() == Some(&current.source))
            .count(),
        1
    );
    assert_eq!(
        project
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Entity(owner)
                && edge.object == RelationEndpoint::Entity(target)
                && edge.evidence.source.as_ref() == Some(&current.source)
                && edge.confidence.get() == 800)
            .count(),
        1
    );
    if nested_function {
        let authored_calls = project
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() > lo
                    && site.source.span().end_byte() < hi
            })
            .collect::<Vec<_>>();
        assert_eq!(authored_calls.len(), 2);
        assert!(
            authored_calls
                .iter()
                .all(|site| site.enclosing == Some(owner))
        );
    }
    (native, project)
}

#[test]
fn native_calls_keep_source_owned_callbacks_and_their_exact_sites() {
    for nested_function in [false, true] {
        let (native, mut project) = callback_call_fixture(nested_function);
        let unchanged = project.clone();
        crate::refinement::retain_typescript_calls_for_test(
            &mut project,
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        assert_eq!(
            project, unchanged,
            "the native site proof preserves the exact callback, call site and target"
        );
    }
}

#[test]
fn native_calls_reject_outer_function_ownership_for_inner_callback_sites() {
    let (native, mut project) = callback_call_fixture(true);
    let site = project
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == "typescript.direct_module_call_site.call")
        .unwrap();
    let source = site.source.clone();
    let outer = project
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "outer")
        .unwrap();
    let full = outer.evidence.source.as_ref().unwrap().span();
    assert!(
        full.start_byte() < source.span().start_byte()
            && full.end_byte() > source.span().end_byte()
    );
    let outer = outer.id;
    let mut edge = project
        .relations
        .iter()
        .find(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Occurrence(site.id)
                && edge.evidence.source.as_ref() == Some(&source)
        })
        .unwrap()
        .clone();
    edge.subject = RelationEndpoint::Entity(outer);
    edge.id = derive_relation_record_id(&edge).unwrap();
    project.relations.push(edge);
    let unchanged = project.clone();
    assert!(
        crate::refinement::retain_typescript_calls_for_test(
            &mut project,
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .is_err()
    );
    assert_eq!(project, unchanged);
}

#[test]
fn supplemental_calls_keep_site_ownership_for_noncallable_contexts() {
    for (source, kind) in [
        (
            "export function target() {}\nexport const run = (value: unknown) => target();\n",
            EntityKind::Variable,
        ),
        (
            "export function target() {}\nexport namespace Context { target(); }\n",
            EntityKind::Namespace,
        ),
    ] {
        let (_, project) = source_call_fixture(source);
        let site = project
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::CallSite)
            .unwrap();
        let owner = project
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        assert_eq!(owner.kind, kind);
        let source = site.source.clone();
        let site_id = site.id;
        let owner = owner.id;
        assert_eq!(site.confidence.get(), 800);
        let unchanged = project.clone();
        let mut analysis = FirstSliceProjectAnalysis::new(project.clone(), true);
        analysis
            .append_supplemental_relations(project, true)
            .unwrap();
        let document = analysis.into_parts().0.remove(0);
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.subject == RelationEndpoint::Entity(owner)
                    && edge.evidence.source.as_ref() == Some(&source)),
            "a noncallable context never becomes a Calls subject"
        );
        assert!(
            document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.subject == RelationEndpoint::Occurrence(site_id)
                    && edge.evidence.source.as_ref() == Some(&source))
        );
        assert_eq!(
            document, unchanged,
            "the original site, target, source, provenance and confidence remain unchanged"
        );
    }
}

fn cross_partition_call_fixture(consumer: &str) -> (NormalizedIrDocument, NormalizedIrDocument) {
    cross_partition_call_fixture_with_decoy(consumer, None)
}

fn cross_partition_call_fixture_with_decoy(
    consumer: &str,
    decoy: Option<&str>,
) -> (NormalizedIrDocument, NormalizedIrDocument) {
    // This fixture checks real semantic output and public merging in process;
    // native host isolation is qualified separately.
    use rootlight_adapter_sdk::{
        AnalysisUnitId, BuildTargetId, EncodingId, GenerationBoundSnapshot, LanguageId,
        MemoryAdmissionPolicy, ParseProvider, ProjectAnalysisLimits, ProjectSourceInput,
        execute_project_analysis,
    };

    let provider = "export function target() {}\n";
    let fixture = TempDir::new().unwrap();
    let mut source_inputs = vec![("src/consumer.ts", consumer), ("src/provider.ts", provider)];
    if let Some(decoy) = decoy {
        source_inputs.push(("src/decoy.ts", decoy));
    }
    write_language_fixture(fixture.path(), &source_inputs);
    let mut service = FirstSliceService::new(source_inputs.len()).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let native = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let native = native.document();
    let analyze = |paths: &[&str]| {
        let files = native
            .files
            .iter()
            .filter(|file| paths.contains(&file.path.as_str()))
            .collect::<Vec<_>>();
        let snapshots = files
            .iter()
            .map(|file| {
                let bytes = source_inputs
                    .iter()
                    .find(|(path, _)| *path == file.path)
                    .unwrap()
                    .1;
                SourceSnapshot::from_persisted(
                    native.repository,
                    RelativePath::parse(Path::new(&file.path)).unwrap(),
                    file.id,
                    file.content_hash,
                    bytes.as_bytes().to_vec(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let sources = files
            .iter()
            .map(|file| {
                SourceRef::new(
                    native.repository,
                    native.generation,
                    SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
                    file.content_hash,
                    None,
                )
            })
            .collect::<Vec<_>>();
        let mut inputs = snapshots
            .iter()
            .zip(&sources)
            .map(|(snapshot, source)| {
                ProjectSourceInput::new(
                    GenerationBoundSnapshot::new(snapshot, source).unwrap(),
                    LanguageId::new("typescript").unwrap(),
                    EncodingId::utf8(),
                    false,
                    Vec::new(),
                )
            })
            .collect::<Vec<_>>();
        // Project requests require path identity order, independent of persisted file order.
        inputs.sort_unstable_by(|left, right| {
            left.source()
                .path()
                .identity_bytes()
                .cmp(right.source().path().identity_bytes())
        });
        let parser = TreeSitterProvider::new(parser_config(64 * 1024).unwrap()).unwrap();
        let limits =
            provider_analysis_limits(&analysis_limits(64 * 1024).unwrap(), parser.capabilities())
                .unwrap()
                .with_project_limits(
                    ProjectAnalysisLimits::new(
                        source_inputs.len(),
                        256 * 1024,
                        64 * 1024,
                        64,
                        128 * 1024,
                        128,
                        128,
                    )
                    .unwrap(),
                );
        let context = BuildContextIdentity::new(first_slice_build_context());
        let manifest = b"supplemental-cross-partition-call-fixture";
        let config = content_hash(manifest);
        let analyzer = rootlight_adapters::SemanticProjectAnalyzer::new(
            SemanticProjectLanguage::TypeScript,
            Arc::new(parser),
            ProducerIdentity::new(
                if decoy.is_some() {
                    "rootlight-project-semantics"
                } else {
                    "rootlight-supplemental-call-test"
                },
                "1.0.0",
                config,
            )
            .unwrap(),
            content_hash(b"supplemental-call-test-binary"),
            context,
        )
        .unwrap();
        let request = rootlight_adapter_sdk::ProjectAnalysisRequest::new(
            AnalysisUnitId::new("fixture.supplemental-calls").unwrap(),
            BuildTargetId::new("//fixture:supplemental-calls").unwrap(),
            context,
            config,
            manifest,
            inputs,
            AnalysisTier::TierB,
            &limits,
        )
        .unwrap();
        execute_project_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap()
        .document()
        .clone()
    };
    let mut primary = FirstSliceProjectAnalysis::new(analyze(&["src/consumer.ts"]), true);
    primary
        .append_partition(analyze(&["src/provider.ts"]), true)
        .unwrap();
    let mut complete_paths = vec!["src/consumer.ts", "src/provider.ts"];
    if decoy.is_some() {
        primary
            .append_partition(analyze(&["src/decoy.ts"]), true)
            .unwrap();
        complete_paths.push("src/decoy.ts");
    }
    (primary.into_parts().0.remove(0), analyze(&complete_paths))
}

struct ExpectedPartitionImport {
    occurrences: Vec<OccurrenceRecord>,
    references: Vec<RelationRecord>,
    gaps: Vec<SkippedRegion>,
}

fn expected_partition_import(
    primary: &NormalizedIrDocument,
    supplemental: &NormalizedIrDocument,
    source: &str,
) -> ExpectedPartitionImport {
    const PROVIDER: &str = "export function target() {}\n";
    assert!(source.starts_with("import { target } from './provider';\n"));
    let consumer = primary
        .files
        .iter()
        .find(|file| file.path == "src/consumer.ts")
        .unwrap();
    let provider = primary
        .files
        .iter()
        .find(|file| file.path == "src/provider.ts")
        .unwrap();
    assert_eq!(consumer.content_hash, content_hash(source.as_bytes()));
    assert_eq!(consumer.byte_length, u64::try_from(source.len()).unwrap());
    assert_eq!(provider.content_hash, content_hash(PROVIDER.as_bytes()));
    let declaration = SourceSpan::new(
        provider.id,
        u64::try_from(PROVIDER.find("function target").unwrap()).unwrap(),
        u64::try_from(PROVIDER.trim_end().len()).unwrap(),
    )
    .unwrap();
    let origins = primary
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Function
                && entity.canonical_name == "target"
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|evidence| evidence.span() == declaration)
        })
        .collect::<Vec<_>>();
    assert_eq!(origins.len(), 1);
    let target = origins[0].id;
    let start = source.find("target").unwrap();
    let field = SourceSpan::new(
        consumer.id,
        u64::try_from(start).unwrap(),
        u64::try_from(start + "target".len()).unwrap(),
    )
    .unwrap();
    let local = primary
        .occurrences
        .iter()
        .filter(|site| site.source.span() == field && site.role == OccurrenceRole::Definition)
        .collect::<Vec<_>>();
    assert_eq!(local.len(), 1);
    let OccurrenceTarget::Resolved { symbol: alias } = local[0].target else {
        panic!("the unaliased import keeps its local Definition")
    };
    assert_ne!(alias, target);
    assert!(
        primary
            .entities
            .iter()
            .any(|entity| entity.id == alias && entity.kind == EntityKind::Import)
    );
    let mut replacements = Vec::new();
    let mut references = Vec::new();
    let mut occurrences = Vec::new();
    for old in &primary.occurrences {
        if old.source.span() != field
            || old.syntax_kind != "typescript.import_name.reference"
            || !matches!(
                old.role,
                OccurrenceRole::Reference | OccurrenceRole::ImportUse
            )
        {
            occurrences.push(old.clone());
            continue;
        }
        assert_eq!(
            old.target,
            OccurrenceTarget::Unresolved {
                text_hash: content_hash(b"target")
            }
        );
        assert_eq!(old.source.content_hash(), consumer.content_hash);
        let owner = primary
            .entities
            .iter()
            .find(|entity| Some(entity.id) == old.enclosing)
            .unwrap();
        assert_eq!(owner.kind, EntityKind::Module);
        assert_eq!(owner.container, Some(ContainerRef::File(consumer.id)));
        assert_eq!(
            owner.evidence.source.as_ref().unwrap().span(),
            SourceSpan::new(consumer.id, 0, consumer.byte_length).unwrap()
        );
        assert_ne!(owner.id, alias);
        assert_ne!(owner.id, target);
        let mut expected = old.clone();
        expected.target = OccurrenceTarget::Resolved { symbol: target };
        expected.confidence = rootlight_ir::Confidence::new(match old.role {
            OccurrenceRole::Reference => 850,
            OccurrenceRole::ImportUse => 950,
            _ => unreachable!(),
        })
        .unwrap();
        expected.id = rootlight_ir::derive_occurrence_record_id(&expected).unwrap();
        let actual = supplemental
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span() == field
                    && site.role == old.role
                    && site.syntax_kind == "typescript.import_name.reference"
            })
            .collect::<Vec<_>>();
        assert_eq!(actual.len(), 1);
        assert_eq!(
            actual[0], &expected,
            "the complete SDK pair supplies exactly the source-derived import binding"
        );
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: expected.repository,
            generation: expected.generation,
            subject: RelationEndpoint::Occurrence(expected.id),
            predicate: RelationPredicate::RefersTo,
            object: RelationEndpoint::Entity(target),
            confidence: expected.confidence,
            evidence_kind: rootlight_ir::EvidenceKind::Derived,
            provenance: expected.provenance,
            evidence: expected.evidence.clone(),
        };
        edge.id = derive_relation_record_id(&edge).unwrap();
        assert!(supplemental.relations.contains(&edge));
        references.push(edge);
        replacements.push(expected);
    }
    assert_eq!(replacements.len(), 2);
    assert_eq!(
        replacements
            .iter()
            .map(|site| site.role)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([OccurrenceRole::Reference, OccurrenceRole::ImportUse])
    );
    let unresolved = primary
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.source.span() == field && gap.detail == "ecmascript-import-name-target-unavailable"
        })
        .collect::<Vec<_>>();
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0].source, replacements[0].source);
    assert_eq!(unresolved[0].provenance, replacements[0].provenance);
    assert_eq!(unresolved[0].domain, rootlight_ir::FactDomain::Relations);
    let gaps = primary
        .skipped_regions
        .iter()
        .filter(|gap| gap.id != unresolved[0].id)
        .cloned()
        .collect();
    // Only the two independently located statement fields are replaced. Every
    // body reference/call and local Definition remains an exact primary record.
    occurrences.extend(replacements);
    ExpectedPartitionImport {
        occurrences,
        references,
        gaps,
    }
}

fn assert_partition_import(
    primary: &NormalizedIrDocument,
    actual: &NormalizedIrDocument,
    expected: &ExpectedPartitionImport,
) {
    assert_eq!(actual.occurrences, expected.occurrences);
    assert_eq!(actual.entities, primary.entities);
    assert_eq!(actual.files, primary.files);
    assert_eq!(actual.provenance, primary.provenance);
    assert_eq!(actual.skipped_regions, expected.gaps);
    let source = expected.references[0].evidence.source.as_ref().unwrap();
    let mut references = actual
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.evidence.source.as_ref() == Some(source)
        })
        .cloned()
        .collect::<Vec<_>>();
    references.sort_unstable_by_key(|edge| edge.id);
    let mut expected_references = expected.references.clone();
    expected_references.sort_unstable_by_key(|edge| edge.id);
    assert_eq!(references, expected_references);
}

#[test]
fn supplemental_calls_reuse_unresolved_primary_sites_across_partitions() {
    for (source, kind) in [
        (
            "import { target } from './provider';\ntarget();\n",
            EntityKind::Module,
        ),
        (
            "import { target } from './provider';\nexport const run = () => target();\n",
            EntityKind::Variable,
        ),
    ] {
        let (primary, supplemental) = cross_partition_call_fixture(source);
        let site = primary
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::CallSite)
            .unwrap();
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        assert_eq!(site.confidence.get(), 800);
        assert!(
            primary
                .entities
                .iter()
                .any(|entity| Some(entity.id) == site.enclosing && entity.kind == kind)
        );
        let resolved = supplemental
            .occurrences
            .iter()
            .find(|resolved| {
                resolved.role == OccurrenceRole::CallSite && resolved.source == site.source
            })
            .unwrap();
        let OccurrenceTarget::Resolved { symbol } = resolved.target else {
            panic!("the complete pair resolves its imported callee");
        };
        let mut compatible = resolved.clone();
        compatible.id = site.id;
        compatible.target = site.target.clone();
        assert_eq!(&compatible, site);
        let expected = supplemental
            .relations
            .iter()
            .find(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.subject == RelationEndpoint::Occurrence(resolved.id)
            })
            .unwrap();
        let mut expected = expected.clone();
        expected.subject = RelationEndpoint::Occurrence(site.id);
        for parent in &mut expected.evidence.derivation {
            if *parent == FactRef::Fact(resolved.id) {
                *parent = FactRef::Fact(site.id);
            }
        }
        expected.id = derive_relation_record_id(&expected).unwrap();
        let unchanged = primary.clone();
        let imported = expected_partition_import(&primary, &supplemental, source);
        let mut analysis = FirstSliceProjectAnalysis::new(primary, true);
        analysis
            .append_supplemental_relations(supplemental, true)
            .unwrap();
        let document = analysis.into_parts().0.remove(0);
        assert!(
            document.relations.contains(&expected),
            "the supplemental callee binding retains its primary physical call site"
        );
        assert_eq!(expected.object, RelationEndpoint::Entity(symbol));
        assert_partition_import(&unchanged, &document, &imported);
        assert!(
            unchanged
                .relations
                .iter()
                .all(|edge| document.relations.contains(edge)),
            "all primary relations stay unchanged"
        );
        let calls = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source == expected.evidence.source
            })
            .collect::<Vec<_>>();
        assert_eq!(calls, vec![&expected]);
        rootlight_ir::validate_ir_document(
            &document,
            &rootlight_ir::IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

#[test]
fn supplemental_calls_reject_incompatible_primary_site_captures() {
    let consumer = "import { target } from './provider';\nexport const run = () => target();\n";
    let (primary, supplemental) = cross_partition_call_fixture(consumer);
    for mutation in 0..4 {
        let mut supplemental = supplemental.clone();
        let site = supplemental
            .occurrences
            .iter_mut()
            .find(|site| site.role == OccurrenceRole::CallSite)
            .unwrap();
        let old = site.id;
        match mutation {
            0 => site.enclosing = None,
            1 => site.syntactic_text_hash = content_hash(b"another"),
            2 => site.syntax_kind = "another.call".to_owned(),
            3 => site.confidence = rootlight_ir::Confidence::new(900).unwrap(),
            _ => unreachable!(),
        }
        site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
        let new = site.id;
        let source = site.source.clone();
        let confidence = site.confidence;
        for edge in &mut supplemental.relations {
            if edge.subject == RelationEndpoint::Occurrence(old) {
                edge.subject = RelationEndpoint::Occurrence(new);
                edge.confidence = confidence;
            }
            for parent in &mut edge.evidence.derivation {
                if *parent == FactRef::Fact(old) {
                    *parent = FactRef::Fact(new);
                }
            }
            edge.id = derive_relation_record_id(edge).unwrap();
        }
        rootlight_ir::validate_ir_document(
            &supplemental,
            &rootlight_ir::IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let imported = expected_partition_import(&primary, &supplemental, consumer);
        let mut analysis = FirstSliceProjectAnalysis::new(primary.clone(), true);
        analysis
            .append_supplemental_relations(supplemental, true)
            .unwrap();
        let document = analysis.into_parts().0.remove(0);
        assert_partition_import(&primary, &document, &imported);
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&source)),
            "mutation {mutation} cannot borrow a different primary capture"
        );
        rootlight_ir::validate_ir_document(
            &document,
            &rootlight_ir::IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

struct ProjectCallRecoveryFixture {
    primary: NormalizedIrDocument,
    supplemental: NormalizedIrDocument,
    site: OccurrenceRecord,
    incoming: OccurrenceRecord,
    incoming_edge: RelationRecord,
    reference: OccurrenceRecord,
    reference_edge: RelationRecord,
    decoy: SymbolId,
    wrong_owner: SymbolId,
    owner_edge: RelationRecord,
}

fn project_call_recovery_fixture() -> ProjectCallRecoveryFixture {
    let source = concat!(
        "// λ😀 direct call\n",
        "import { target } from './provider';\n",
        "export function run() { return target(); }\n",
        "export function unrelated() { return 0; }\n",
    );
    let decoy = "export function target() { return 1; }\n";
    let (primary, supplemental) = cross_partition_call_fixture_with_decoy(source, Some(decoy));
    let consumer = primary
        .files
        .iter()
        .find(|file| file.path == "src/consumer.ts")
        .unwrap();
    let start = source.find("return target();").unwrap() + "return ".len();
    let span = SourceSpan::new(
        consumer.id,
        u64::try_from(start).unwrap(),
        u64::try_from(start + "target".len()).unwrap(),
    )
    .unwrap();
    let site = primary
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::CallSite && site.source.span() == span)
        .unwrap()
        .clone();
    assert_eq!(site.syntax_kind, "typescript.call.call");
    assert_eq!(
        site.target,
        OccurrenceTarget::Unresolved {
            text_hash: site.syntactic_text_hash
        }
    );
    assert_eq!(site.syntactic_text_hash, content_hash(b"target"));
    assert_eq!(site.confidence.get(), 800);
    assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
    let owner = primary
        .entities
        .iter()
        .find(|entity| Some(entity.id) == site.enclosing)
        .unwrap();
    assert_eq!(owner.kind, EntityKind::Function);
    assert_eq!(owner.canonical_name, "run");
    let function = |path: &str, name: &str| {
        let file = primary.files.iter().find(|file| file.path == path).unwrap();
        let entities = primary
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Function
                    && entity.canonical_name == name
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == file.id)
            })
            .collect::<Vec<_>>();
        let [entity] = entities.as_slice() else {
            panic!("one authored {name} in {path}")
        };
        entity.id
    };
    let target = function("src/provider.ts", "target");
    let decoy = function("src/decoy.ts", "target");
    let wrong_owner = function("src/consumer.ts", "unrelated");
    assert_ne!(target, decoy);
    assert_ne!(owner.id, wrong_owner);
    let provider = primary
        .files
        .iter()
        .find(|file| file.path == "src/provider.ts")
        .unwrap();
    let definition_span = SourceSpan::new(provider.id, 16, 22).unwrap();
    let definitions = primary
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition && site.source.span() == definition_span
        })
        .collect::<Vec<_>>();
    let [definition] = definitions.as_slice() else {
        panic!("one written provider Function Definition")
    };
    assert_eq!(
        definition.target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    let calls = supplemental
        .occurrences
        .iter()
        .filter(|call| call.role == OccurrenceRole::CallSite && call.source == site.source)
        .collect::<Vec<_>>();
    let [incoming] = calls.as_slice() else {
        panic!("one real SDK call capture")
    };
    assert_eq!(
        incoming.target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    let mut compatible = (*incoming).clone();
    compatible.id = site.id;
    compatible.target = site.target.clone();
    assert_eq!(compatible, site);
    let edges = supplemental
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Occurrence(incoming.id)
        })
        .collect::<Vec<_>>();
    let [edge] = edges.as_slice() else {
        panic!("one source-derived SDK Calls")
    };
    assert_eq!(edge.object, RelationEndpoint::Entity(target));
    assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
    assert_eq!(edge.evidence_kind, rootlight_ir::EvidenceKind::Derived);
    assert!(edge.evidence.derivation.is_empty());
    assert_eq!(edge.provenance, incoming.provenance);
    assert_eq!(edge.confidence, incoming.confidence);
    let producer = supplemental
        .provenance
        .iter()
        .find(|record| record.id == edge.provenance)
        .unwrap();
    assert_eq!(
        producer.producer_kind,
        rootlight_ir::ProducerKind::Derivation
    );
    assert_eq!(producer.producer.name(), "rootlight-project-semantics");
    assert_eq!(producer.tier, AnalysisTier::TierB);
    let mut expected = (*edge).clone();
    expected.subject = RelationEndpoint::Entity(owner.id);
    expected.id = derive_relation_record_id(&expected).unwrap();
    let references = supplemental
        .occurrences
        .iter()
        .filter(|reference| {
            reference.role == OccurrenceRole::Reference
                && reference.source == site.source
                && reference.syntax_kind == "typescript.identifier.reference"
        })
        .collect::<Vec<_>>();
    let [reference] = references.as_slice() else {
        panic!("one independent same-span SDK Reference")
    };
    assert_eq!(
        reference.target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    let original_reference = primary
        .occurrences
        .iter()
        .find(|reference| {
            reference.role == OccurrenceRole::Reference
                && reference.source == site.source
                && reference.syntax_kind == "typescript.identifier.reference"
        })
        .unwrap();
    assert_eq!(
        original_reference.target,
        OccurrenceTarget::Unresolved {
            text_hash: original_reference.syntactic_text_hash
        }
    );
    let mut compatible_reference = (*reference).clone();
    compatible_reference.id = original_reference.id;
    compatible_reference.target = original_reference.target.clone();
    compatible_reference.confidence = original_reference.confidence;
    assert_eq!(&compatible_reference, original_reference);
    let reference_edges = supplemental
        .relations
        .iter()
        .filter(|edge| {
            edge.subject == RelationEndpoint::Occurrence(reference.id)
                && edge.predicate == RelationPredicate::RefersTo
        })
        .collect::<Vec<_>>();
    let [reference_edge] = reference_edges.as_slice() else {
        panic!("one independent Reference RefersTo")
    };
    assert_eq!(reference_edge.object, RelationEndpoint::Entity(target));
    let incoming = (*incoming).clone();
    let reference = (*reference).clone();
    let reference_edge = (*reference_edge).clone();
    let incoming_edge = (*edge).clone();
    ProjectCallRecoveryFixture {
        primary,
        supplemental,
        site,
        incoming,
        incoming_edge,
        reference,
        reference_edge,
        decoy,
        wrong_owner,
        owner_edge: expected,
    }
}

fn exact_project_call_site<'a>(
    document: &'a NormalizedIrDocument,
    original: &OccurrenceRecord,
) -> &'a OccurrenceRecord {
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite && site.source == original.source)
        .collect::<Vec<_>>();
    let [site] = sites.as_slice() else {
        panic!("one source-exact public CallSite")
    };
    assert_eq!(site.enclosing, original.enclosing);
    assert_eq!(site.syntax_kind, original.syntax_kind);
    assert_eq!(site.syntactic_text_hash, original.syntactic_text_hash);
    assert_eq!(site.evidence.source, original.evidence.source);
    assert_eq!(
        rootlight_ir::derive_occurrence_record_id(site).unwrap(),
        site.id
    );
    site
}

fn assert_independent_call_reference(
    document: &NormalizedIrDocument,
    fixture: &ProjectCallRecoveryFixture,
) {
    let references = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.source == fixture.site.source
                && site.syntax_kind == "typescript.identifier.reference"
        })
        .collect::<Vec<_>>();
    assert_eq!(references, vec![&fixture.reference]);
    let edges = document
        .relations
        .iter()
        .filter(|edge| edge.subject == RelationEndpoint::Occurrence(fixture.reference.id))
        .collect::<Vec<_>>();
    assert_eq!(edges, vec![&fixture.reference_edge]);
}

fn assert_project_site_and_owner_calls(
    document: &NormalizedIrDocument,
    fixture: &ProjectCallRecoveryFixture,
) {
    let calls = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&fixture.site.source)
        })
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 2);
    assert!(calls.contains(&&fixture.owner_edge));
    assert!(calls.contains(&&fixture.incoming_edge));
    assert!(document.relations.iter().all(|edge| {
        edge.evidence.source.as_ref() != Some(&fixture.site.source)
            || edge.predicate != RelationPredicate::DispatchCandidate
    }));
}

#[test]
fn supplemental_exact_project_callsite_survives_normal_resolution_without_duplicate_calls() {
    let fixture = project_call_recovery_fixture();
    let mut analysis = FirstSliceProjectAnalysis::new(fixture.primary.clone(), true);
    analysis
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    analysis
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    let merged = analysis.into_parts().0.remove(0);
    let recovered = exact_project_call_site(&merged, &fixture.site);
    assert_eq!(
        recovered, &fixture.incoming,
        "primary={:?}, admitted SDK={:?}, merged={:?}",
        fixture.site.target, fixture.incoming.target, recovered.target
    );
    assert_ne!(recovered.id, fixture.site.id);
    assert!(
        merged
            .occurrences
            .iter()
            .all(|site| site.id != fixture.site.id)
    );
    assert_independent_call_reference(&merged, &fixture);
    assert_project_site_and_owner_calls(&merged, &fixture);
    let after = ResolutionEngine::default()
        .apply_document(
            merged,
            ResolverFactContext::new(content_hash(b"project-call-recovery-test")),
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        exact_project_call_site(&after, &fixture.site),
        &fixture.incoming
    );
    assert_independent_call_reference(&after, &fixture);
    assert_project_site_and_owner_calls(&after, &fixture);
    let definitions = |document: &NormalizedIrDocument| {
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
            .map(|site| (site.id, site.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(definitions(&after), definitions(&fixture.primary));
    assert_eq!(
        after
            .entities
            .iter()
            .map(|entity| (entity.id, entity.clone()))
            .collect::<BTreeMap<_, _>>(),
        fixture
            .primary
            .entities
            .iter()
            .map(|entity| (entity.id, entity.clone()))
            .collect::<BTreeMap<_, _>>()
    );
    rootlight_ir::validate_ir_document(&after, &IrLimits::default(), &ExtensionSupport::default())
        .unwrap();
}

#[test]
fn imported_site_owned_call_moves_with_the_resolved_occurrence() {
    let decoy = "export function target() { return 0; }\n";
    for source in [
        "import { target } from './provider';\ntarget();\n",
        "import { target } from './provider';\nexport const later = () => target();\n",
    ] {
        let (primary, supplemental) = cross_partition_call_fixture_with_decoy(source, Some(decoy));
        let old = primary
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::CallSite)
            .unwrap()
            .clone();
        let site = supplemental
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::CallSite && site.source == old.source)
            .unwrap()
            .clone();
        assert!(matches!(old.target, OccurrenceTarget::Unresolved { .. }));
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("the complete project resolves the call")
        };
        let expected = supplemental
            .relations
            .iter()
            .find(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == RelationPredicate::Calls
            })
            .unwrap()
            .clone();
        assert_eq!(expected.object, RelationEndpoint::Entity(symbol));
        let mut analysis = FirstSliceProjectAnalysis::new(primary, true);
        for _ in 0..2 {
            analysis
                .append_supplemental_relations(supplemental.clone(), true)
                .unwrap();
        }
        let resolved = ResolutionEngine::default()
            .apply_document(
                analysis.into_parts().0.remove(0),
                ResolverFactContext::new(content_hash(b"imported-site-call")),
                &deadline(),
            )
            .unwrap();
        assert_eq!(exact_project_call_site(&resolved, &old), &site);
        let edges = resolved
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source == expected.evidence.source
            })
            .collect::<Vec<_>>();
        assert_eq!(edges, vec![&expected]);
        assert!(
            resolved
                .relations
                .iter()
                .all(|edge| edge.subject != RelationEndpoint::Occurrence(old.id))
        );
        rootlight_ir::validate_ir_document(
            &resolved,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

#[test]
fn imported_site_owned_call_requires_both_site_and_reference_evidence() {
    let source = "import { target } from './provider';\ntarget();\n";
    let (primary, mut supplemental) = cross_partition_call_fixture_with_decoy(
        source,
        Some("export function target() { return 0; }\n"),
    );
    let old = primary
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::CallSite)
        .unwrap()
        .clone();
    let reference = supplemental
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Reference && site.source == old.source)
        .unwrap()
        .id;
    let n = supplemental.relations.len();
    supplemental
        .relations
        .retain(|edge| edge.subject != RelationEndpoint::Occurrence(reference));
    assert_eq!(supplemental.relations.len() + 1, n);
    let mut analysis = FirstSliceProjectAnalysis::new(primary, true);
    analysis
        .append_supplemental_relations(supplemental, true)
        .unwrap();
    let merged = analysis.into_parts().0.remove(0);
    assert_eq!(exact_project_call_site(&merged, &old), &old);
    assert_eq!(
        merged
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Occurrence(old.id))
            .count(),
        1
    );
}

#[test]
fn replacing_an_imported_call_rejects_dependents_of_its_old_edge() {
    use crate::supplemental_module_occurrences::{RecoveryScope, capture, prepare};
    let source = "import { target } from './provider';\nexport const run = () => target();\n";
    let (mut primary, supplemental) = cross_partition_call_fixture_with_decoy(
        source,
        Some("export function target() { return 0; }\n"),
    );
    let cancellation = deadline();
    let captured = capture(&supplemental, RecoveryScope::Ordinary, &cancellation)
        .unwrap()
        .unwrap();
    let ordinary =
        crate::supplemental_project_relations(&primary, supplemental, &[], &cancellation).unwrap();
    let previous = ordinary
        .iter()
        .find(|edge| {
            edge.predicate == RelationPredicate::Calls
                && matches!(edge.subject, RelationEndpoint::Occurrence(_))
        })
        .unwrap()
        .clone();
    primary.relations.extend(ordinary);
    let plan = prepare(&primary, &captured, &cancellation).unwrap();
    let mut dependent = previous.clone();
    dependent.subject = previous.object;
    dependent
        .evidence
        .derivation
        .push(FactRef::Fact(previous.id));
    dependent.id = derive_relation_record_id(&dependent).unwrap();
    primary.relations.push(dependent);
    let before = primary.clone();
    assert!(
        plan.admit(&mut primary, &IrLimits::default(), &cancellation)
            .is_err()
    );
    assert_eq!(before, primary);
}

#[test]
fn supplemental_project_callsite_requires_its_exact_incoming_call_custody() {
    let fixture = project_call_recovery_fixture();
    for mutation in [
        "missing_edge",
        "owner",
        "ambiguous_owner",
        "ambiguous_target",
        "site_span",
        "edge_span",
        "producer",
        "edge_producer",
        "edge_target",
    ] {
        let mut supplemental = fixture.supplemental.clone();
        let foreign = if matches!(mutation, "producer" | "edge_producer") {
            let mut record = supplemental
                .provenance
                .iter()
                .find(|record| record.id == fixture.incoming.provenance)
                .unwrap()
                .clone();
            record.producer_kind = rootlight_ir::ProducerKind::Rule;
            record.rule = Some("unrelated-call-rule".to_owned());
            record.id = rootlight_ir::derive_provenance_record_id(&record).unwrap();
            let id = record.id;
            supplemental.provenance.push(record);
            Some(id)
        } else {
            None
        };
        let shifted_source = |source: &SourceRef| {
            SourceRef::new(
                source.repository(),
                source.generation(),
                SourceSpan::new(
                    source.span().file(),
                    source.span().start_byte() + 1,
                    source.span().end_byte(),
                )
                .unwrap(),
                source.content_hash(),
                None,
            )
        };
        let mut incoming = fixture.incoming.clone();
        match mutation {
            "owner" => incoming.enclosing = Some(fixture.wrong_owner),
            "site_span" => {
                incoming.source = shifted_source(&incoming.source);
                incoming.evidence.source = Some(incoming.source.clone());
            }
            "producer" => incoming.provenance = foreign.unwrap(),
            _ => {}
        }
        incoming.id = rootlight_ir::derive_occurrence_record_id(&incoming).unwrap();
        let retained = supplemental
            .occurrences
            .iter_mut()
            .find(|site| site.id == fixture.incoming.id)
            .unwrap();
        *retained = incoming.clone();
        supplemental
            .relations
            .retain(|edge| edge.id != fixture.incoming_edge.id);
        let mut edge = fixture.incoming_edge.clone();
        edge.subject = RelationEndpoint::Occurrence(incoming.id);
        match mutation {
            "site_span" => edge.evidence.source = Some(incoming.source.clone()),
            "edge_span" => {
                edge.evidence.source = Some(shifted_source(edge.evidence.source.as_ref().unwrap()))
            }
            "producer" | "edge_producer" => edge.provenance = foreign.unwrap(),
            "edge_target" => edge.object = RelationEndpoint::Entity(fixture.decoy),
            _ => {}
        }
        edge.id = derive_relation_record_id(&edge).unwrap();
        if mutation != "missing_edge" {
            supplemental.relations.push(edge.clone());
        }
        match mutation {
            "ambiguous_owner" => {
                let mut duplicate = incoming.clone();
                duplicate.enclosing = Some(fixture.wrong_owner);
                duplicate.id = rootlight_ir::derive_occurrence_record_id(&duplicate).unwrap();
                edge.subject = RelationEndpoint::Occurrence(duplicate.id);
                edge.id = derive_relation_record_id(&edge).unwrap();
                supplemental.occurrences.push(duplicate);
                supplemental.relations.push(edge);
            }
            "ambiguous_target" => {
                edge.object = RelationEndpoint::Entity(fixture.decoy);
                edge.id = derive_relation_record_id(&edge).unwrap();
                supplemental.relations.push(edge);
            }
            _ => {}
        }
        rootlight_ir::validate_ir_document(
            &supplemental,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let mut analysis = FirstSliceProjectAnalysis::new(fixture.primary.clone(), true);
        analysis
            .append_supplemental_relations(supplemental, true)
            .unwrap();
        let merged = analysis.into_parts().0.remove(0);
        assert_eq!(
            exact_project_call_site(&merged, &fixture.site),
            &fixture.site,
            "{mutation} must not replace the primary CallSite"
        );
        assert_independent_call_reference(&merged, &fixture);
        let after = ResolutionEngine::default()
            .apply_document(
                merged,
                ResolverFactContext::new(content_hash(b"project-call-recovery-test")),
                &deadline(),
            )
            .unwrap();
        let site = exact_project_call_site(&after, &fixture.site);
        assert!(
            !matches!(site.target, OccurrenceTarget::Resolved { .. }),
            "{mutation} cannot acquire a unique imported target through normal scoring: {:?}",
            site.target
        );
        assert_independent_call_reference(&after, &fixture);
        assert!(
            after.relations.iter().all(|edge| {
                edge.subject != RelationEndpoint::Occurrence(site.id)
                    || edge.predicate != RelationPredicate::Calls
            }),
            "{mutation} cannot publish exact occurrence Calls"
        );
    }
}

fn unproved_invocation_refinement_fixture(
    language: &str,
) -> (NormalizedIrDocument, NormalizedIrDocument) {
    let mut source = String::from(concat!(
        "export function target() {}\n",
        "class Base {} class Child extends Base { constructor() { super(); } }\n",
        "export function run() { target = holder.Target; new target(); ",
        "new holder.Target(); holder[key](); ",
        "(target)(); import('./peer'); }\n",
    ));
    if language == "typescript" {
        source.push_str("function asserted() { target!(); }\n");
    }
    source_project_refinement_fixture(language, &source)
}

fn source_project_refinement_fixture(
    language: &str,
    source: &str,
) -> (NormalizedIrDocument, NormalizedIrDocument) {
    use rootlight_adapter_sdk::{
        AnalysisUnitId, BuildTargetId, EncodingId, GenerationBoundSnapshot, LanguageId,
        MemoryAdmissionPolicy, ParseProvider, ProjectAnalysisLimits, ProjectSourceInput,
        execute_project_analysis,
    };

    let suffix = if language == "typescript" { "ts" } else { "js" };
    let (native, _) = structural_refinement_fixture(suffix, source);
    let file = &native.files[0];
    let snapshot = SourceSnapshot::from_persisted(
        native.repository,
        RelativePath::parse(Path::new(&file.path)).unwrap(),
        file.id,
        file.content_hash,
        source.as_bytes().to_vec(),
    )
    .unwrap();
    let full = SourceRef::new(
        native.repository,
        native.generation,
        SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
        file.content_hash,
        None,
    );
    let input = ProjectSourceInput::new(
        GenerationBoundSnapshot::new(&snapshot, &full).unwrap(),
        LanguageId::new(language).unwrap(),
        EncodingId::utf8(),
        false,
        Vec::new(),
    );
    let parser = TreeSitterProvider::new(parser_config(64 * 1024).unwrap()).unwrap();
    let limits =
        provider_analysis_limits(&analysis_limits(64 * 1024).unwrap(), parser.capabilities())
            .unwrap()
            .with_project_limits(
                ProjectAnalysisLimits::new(1, 256 * 1024, 64 * 1024, 64, 128 * 1024, 128, 128)
                    .unwrap(),
            );
    let context = BuildContextIdentity::new(first_slice_build_context());
    let manifest = b"unproved-invocation-gap-fixture";
    let config = content_hash(manifest);
    let analyzer = rootlight_adapters::SemanticProjectAnalyzer::new(
        if language == "typescript" {
            SemanticProjectLanguage::TypeScript
        } else {
            SemanticProjectLanguage::JavaScript
        },
        Arc::new(parser),
        ProducerIdentity::new("rootlight-unproved-invocation-test", "1.0.0", config).unwrap(),
        content_hash(b"unproved-invocation-test-binary"),
        context,
    )
    .unwrap();
    let request = rootlight_adapter_sdk::ProjectAnalysisRequest::new(
        AnalysisUnitId::new("fixture.unproved-invocations").unwrap(),
        BuildTargetId::new("//fixture:unproved-invocations").unwrap(),
        context,
        config,
        manifest,
        vec![input],
        AnalysisTier::TierB,
        &limits,
    )
    .unwrap();
    let project = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap()
    .document()
    .clone();
    (native, project)
}

fn unproved_invocation_sites(
    document: &NormalizedIrDocument,
) -> Vec<&rootlight_ir::OccurrenceRecord> {
    document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && matches!(
                    site.syntax_kind.as_str(),
                    "typescript.unproved_constructor.call"
                        | "javascript.unproved_constructor.call"
                        | "typescript.unproved_invocation.call"
                        | "javascript.unproved_invocation.call"
                )
        })
        .collect()
}

fn invocation_relation_gap<'a>(
    document: &'a NormalizedIrDocument,
    site: &rootlight_ir::OccurrenceRecord,
) -> &'a rootlight_ir::SkippedRegion {
    let detail = if site.syntax_kind.contains("unproved_constructor") {
        "ecmascript-constructor-binding-and-dispatch-unavailable"
    } else {
        "ecmascript-invocation-binding-and-dispatch-unavailable"
    };
    let gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.domain == rootlight_ir::FactDomain::Relations
                && gap.reason == rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                && gap.detail == detail
                && gap.source == site.source
                && gap.provenance == site.provenance
        })
        .collect::<Vec<_>>();
    assert_eq!(
        gaps.len(),
        1,
        "the native full callee has one exact Relations gap"
    );
    gaps[0]
}

#[test]
fn unproved_invocation_refinement_preserves_exact_native_relation_gaps() {
    for language in ["typescript", "javascript"] {
        let (native, project) = unproved_invocation_refinement_fixture(language);
        let sites = unproved_invocation_sites(&native);
        assert_eq!(sites.len(), if language == "typescript" { 7 } else { 6 });
        assert!(unproved_invocation_sites(&project).is_empty());
        let refined = crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        for site in sites {
            let gap = invocation_relation_gap(&native, site);
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(refined.occurrences.contains(site));
            assert!(refined.skipped_regions.contains(gap));
            assert_eq!(gap.evidence.source.as_ref(), Some(&site.source));
            assert!(
                refined
                    .provenance
                    .iter()
                    .any(|producer| producer.id == gap.provenance)
            );
            assert!(
                refined
                    .files
                    .iter()
                    .any(|file| file.id == gap.source.span().file()
                        && file.content_hash == gap.source.content_hash())
            );
            assert!(!refined.relations.iter().any(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                ) && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
        for coverage in native.coverage_records.iter().filter(|coverage| {
            coverage.domain == rootlight_ir::FactDomain::Relations
                && !project
                    .coverage_records
                    .iter()
                    .any(|original| original.id == coverage.id)
        }) {
            assert!(
                !refined
                    .coverage_records
                    .iter()
                    .any(|retained| retained.id == coverage.id),
                "individual gaps do not import whole structural Relations coverage"
            );
        }
        rootlight_ir::validate_ir_document(
            &refined,
            &rootlight_ir::IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let repeated = crate::refinement::retain_structural_occurrences(
            refined.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        assert_eq!(repeated, refined);
    }
}

#[test]
fn unproved_invocation_refinement_rejects_unrelated_relation_gaps() {
    for language in ["typescript", "javascript"] {
        let (original, project) = unproved_invocation_refinement_fixture(language);
        let site = unproved_invocation_sites(&original)
            .into_iter()
            .find(|site| site.syntactic_text_hash == content_hash(b"(target)"))
            .unwrap();
        let original_gap = invocation_relation_gap(&original, site);
        for mutation in 0..9 {
            let mut native = original.clone();
            let gap = native
                .skipped_regions
                .iter_mut()
                .find(|gap| gap.id == original_gap.id)
                .unwrap();
            let wrong_source = SourceRef::new(
                gap.source.repository(),
                gap.source.generation(),
                SourceSpan::new(
                    gap.source.span().file(),
                    gap.source.span().start_byte() + 1,
                    gap.source.span().end_byte(),
                )
                .unwrap(),
                gap.source.content_hash(),
                None,
            );
            match mutation {
                0 => {
                    gap.source = wrong_source.clone();
                    gap.evidence.source = Some(wrong_source);
                }
                1 => {
                    gap.detail =
                        "ecmascript-constructor-binding-and-dispatch-unavailable".to_owned()
                }
                2 => gap.detail = "another-structural-relation-unavailable".to_owned(),
                3 => gap.reason = rootlight_ir::SkippedRegionReason::ResourceLimit,
                4 => gap.provenance = rootlight_ids::FactId::from_bytes([173; 20]),
                5 => gap.evidence.source = Some(wrong_source),
                6 => gap.repository = rootlight_ids::RepositoryId::from_bytes([173; 16]),
                7 => gap.generation = rootlight_ids::GenerationId::from_bytes([173; 20]),
                8 => {
                    gap.source = SourceRef::new(
                        gap.source.repository(),
                        gap.source.generation(),
                        gap.source.span(),
                        content_hash(b"another source frame"),
                        None,
                    );
                    gap.evidence.source = Some(gap.source.clone());
                }
                _ => unreachable!(),
            }
            gap.id = rootlight_ir::derive_skipped_region_id(gap).unwrap();
            let rejected = gap.id;
            let refined = crate::refinement::retain_structural_occurrences(
                project.clone(),
                std::slice::from_ref(&native),
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            )
            .unwrap();
            assert!(refined.occurrences.contains(site));
            assert!(
                !refined.skipped_regions.iter().any(|gap| gap.id == rejected),
                "{language}: mutation {mutation} has no matching invocation uncertainty"
            );
            for peer in unproved_invocation_sites(&original)
                .into_iter()
                .filter(|peer| peer.id != site.id)
            {
                assert!(
                    refined
                        .skipped_regions
                        .contains(invocation_relation_gap(&original, peer))
                );
            }
        }
    }
}

#[test]
fn unproved_invocation_refinement_keeps_resolved_project_precedence() {
    for language in ["typescript", "javascript"] {
        let (native, mut project) = unproved_invocation_refinement_fixture(language);
        let site = unproved_invocation_sites(&native)
            .into_iter()
            .find(|site| site.syntactic_text_hash == content_hash(b"target"))
            .unwrap();
        let target = project
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "target")
            .unwrap();
        let mut preferred = site.clone();
        preferred.target = OccurrenceTarget::Resolved { symbol: target.id };
        preferred.provenance = target.provenance;
        preferred.syntax_kind = "fixture.project.call".to_owned();
        preferred.enclosing = project
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "run")
            .map(|entity| entity.id);
        preferred.id = rootlight_ir::derive_occurrence_record_id(&preferred).unwrap();
        project.occurrences.push(preferred.clone());
        let refined = crate::refinement::retain_structural_occurrences(
            project,
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        assert!(refined.occurrences.contains(&preferred));
        assert!(
            !refined
                .occurrences
                .iter()
                .any(|retained| retained.id == site.id)
        );
        assert!(
            !refined
                .skipped_regions
                .contains(invocation_relation_gap(&native, site))
        );
        for peer in unproved_invocation_sites(&native)
            .into_iter()
            .filter(|peer| peer.id != site.id)
        {
            assert!(
                refined
                    .skipped_regions
                    .contains(invocation_relation_gap(&native, peer))
            );
        }
    }
}

#[test]
fn unproved_invocation_refinement_checks_gap_dependencies_quotas_and_cancellation() {
    let (native, project) = unproved_invocation_refinement_fixture("typescript");
    let original_project = project.clone();
    let original_native = native.clone();
    let mut limits = rootlight_ir::IrLimits::default();
    limits.max_skipped_regions = project.skipped_regions.len();
    assert!(matches!(
        crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &limits,
            &deadline(),
        ),
        Err(FirstSliceError::ResourceLimit {
            resource: FirstSliceResource::SkippedRegions,
            ..
        })
    ));
    let cancelled = Cancellation::new();
    cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(matches!(
        crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &cancelled,
        ),
        Err(FirstSliceError::Cancelled(_))
    ));
    let mut missing = native.clone();
    let site = unproved_invocation_sites(&native)[0];
    let gap = invocation_relation_gap(&native, site);
    let gap = missing
        .skipped_regions
        .iter_mut()
        .find(|row| row.id == gap.id)
        .unwrap();
    gap.evidence
        .derivation
        .push(FactRef::Fact(rootlight_ids::FactId::from_bytes([174; 20])));
    gap.id = rootlight_ir::derive_skipped_region_id(gap).unwrap();
    assert!(matches!(
        crate::refinement::retain_structural_occurrences(
            project.clone(),
            &[missing],
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        ),
        Err(FirstSliceError::Identity)
    ));
    assert_eq!(project, original_project);
    assert_eq!(native, original_native);
}

const IDENTIFIER_EFFECT_SOURCE: &str = concat!(
    "export let local = 0;\n",
    "export function run() { local = 1; local += 2; local &&= 3; ++local; local--; return local; }\n",
);
const IDENTIFIER_EFFECT_DETAIL: &str =
    "ecmascript-identifier-effect-binding-and-legality-unavailable";

#[test]
fn identifier_effect_embedded_syntax_keeps_its_direct_host_parser() {
    for (suffix, source, language) in [
        (
            "html",
            "<script>let local = 0; local += 1;</script>",
            "javascript",
        ),
        (
            "astro",
            "<script>let local = 0; local += 1;</script>",
            "typescript",
        ),
        (
            "svelte",
            "<script lang=\"ts\">let local = 0; local += 1;</script>",
            "typescript",
        ),
        (
            "md",
            "```js\nlet local = 0; local += 1;\n```\n",
            "javascript",
        ),
        (
            "md",
            "```ts\nlet local = 0; local += 1;\n```\n",
            "typescript",
        ),
    ] {
        let (native, _) = structural_refinement_fixture(suffix, source);
        let effects = identifier_effect_sites(&native);
        assert_eq!(effects.len(), 2, "{suffix}: {language}");
        let project = file_only_refinement_project(&native);
        let retained = crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        for effect in effects {
            assert!(effect.syntax_kind.starts_with(language));
            assert!(retained.occurrences.contains(effect));
            assert!(
                retained
                    .skipped_regions
                    .contains(identifier_effect_gap(&native, effect))
            );
            let mut wrong_guest = native.clone();
            let site = wrong_guest
                .occurrences
                .iter_mut()
                .find(|row| row.id == effect.id)
                .unwrap();
            site.syntax_kind = site.syntax_kind.replacen(
                language,
                if language == "javascript" {
                    "typescript"
                } else {
                    "javascript"
                },
                1,
            );
            site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            rootlight_ir::validate_ir_document(
                &wrong_guest,
                &rootlight_ir::IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .unwrap();
            assert!(
                matches!(
                    crate::refinement::retain_structural_occurrences(
                        project.clone(),
                        &[wrong_guest],
                        &rootlight_ir::IrLimits::default(),
                        &deadline(),
                    ),
                    Err(FirstSliceError::Identity)
                ),
                "{suffix}: wrong guest language"
            );
            let mut changed = native.clone();
            let mut producer = native
                .provenance
                .iter()
                .find(|row| row.id == effect.provenance)
                .unwrap()
                .clone();
            assert_eq!(producer.language, native.files[0].language);
            producer.language = language.to_owned();
            producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
            let mut gap = identifier_effect_gap(&native, effect).clone();
            gap.provenance = producer.id;
            gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
            let site = changed
                .occurrences
                .iter_mut()
                .find(|row| row.id == effect.id)
                .unwrap();
            site.provenance = producer.id;
            site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            changed.provenance.push(producer);
            changed.skipped_regions.push(gap);
            rootlight_ir::validate_ir_document(
                &changed,
                &rootlight_ir::IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .unwrap();
            assert!(
                matches!(
                    crate::refinement::retain_structural_occurrences(
                        project.clone(),
                        &[changed],
                        &rootlight_ir::IrLimits::default(),
                        &deadline(),
                    ),
                    Err(FirstSliceError::Identity)
                ),
                "{suffix}: {language}"
            );
        }
    }
}

fn identifier_effect_sites(
    document: &NormalizedIrDocument,
) -> Vec<&rootlight_ir::OccurrenceRecord> {
    document
        .occurrences
        .iter()
        .filter(|site| {
            site.syntax_kind
                .starts_with("typescript.unproved_identifier_")
                || site
                    .syntax_kind
                    .starts_with("javascript.unproved_identifier_")
        })
        .collect()
}

fn identifier_effect_gap<'a>(
    document: &'a NormalizedIrDocument,
    site: &rootlight_ir::OccurrenceRecord,
) -> &'a rootlight_ir::SkippedRegion {
    let gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.detail == IDENTIFIER_EFFECT_DETAIL
                && gap.source == site.source
                && gap.evidence == site.evidence
                && gap.provenance == site.provenance
                && gap.domain == rootlight_ir::FactDomain::Relations
                && gap.reason == rootlight_ir::SkippedRegionReason::UnsupportedConstruct
        })
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1);
    gaps[0]
}

// These reconciliation controls exercise partial project evidence. Remove only
// its independent role projections so the parser's real fallback has to pass
// ownership, provenance, legality-gap and quota checks.
fn partial_identifier_effect_fixture(
    language: &str,
    source: &str,
) -> (NormalizedIrDocument, NormalizedIrDocument) {
    let (native, mut project) = source_project_refinement_fixture(language, source);
    let projections: BTreeSet<_> = project
        .occurrences
        .iter()
        .filter(|site| {
            site.syntax_kind.ends_with(".lexical_value.read")
                || site.syntax_kind.ends_with(".lexical_value.write")
        })
        .map(|site| site.id)
        .collect();
    assert!(!projections.is_empty());
    project
        .occurrences
        .retain(|site| !projections.contains(&site.id));
    project.relations.retain(|edge| !matches!(edge.subject, RelationEndpoint::Occurrence(id) if projections.contains(&id)));
    project
        .skipped_regions
        .retain(|gap| gap.detail != "ecmascript-assignment-legality-unverified");
    (native, project)
}

fn identifier_effect_owner_fixture(
    language: &str,
    method: &str,
) -> (String, NormalizedIrDocument, NormalizedIrDocument) {
    let annotation = if language == "typescript" {
        ": number"
    } else {
        ""
    };
    // The outer callback has no declaration of its own. Both analysis
    // routes must still identify the same authored method and variable.
    let source = format!(
        "consume(() => {{\n  let total = 1;\n  const handle = make(() => ({{\n    {method}(next{annotation}) {{ total++; void next; }}\n  }}));\n  void handle;\n}});\nimport {{ {method} as external }} from './peer';\n"
    );
    let (native, project) = partial_identifier_effect_fixture(language, &source);
    let native = identifier_effect_owner_context(native, &project);
    (source, native, project)
}

fn identifier_effect_owner_context(
    mut native: NormalizedIrDocument,
    project: &NormalizedIrDocument,
) -> NormalizedIrDocument {
    let sites = identifier_effect_sites(&native)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let owner = sites[0].enclosing.unwrap();
    assert!(sites.iter().all(|site| site.enclosing == Some(owner)));
    let mut chain = Vec::new();
    let mut next = Some(owner);
    let mut seen = BTreeSet::new();
    while let Some(symbol) = next {
        assert!(seen.insert(symbol));
        let entity = native
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        next = match entity.container {
            Some(ContainerRef::Entity(parent)) => Some(parent),
            Some(ContainerRef::File(_)) => None,
            _ => panic!("fixture owners form a source-owned tree"),
        };
        chain.push(entity.clone());
    }
    chain.reverse();
    let lexical_owner = chain
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable)
        .unwrap()
        .id;
    let mut symbols = BTreeMap::new();
    let mut entities = Vec::new();
    let mut claims = Vec::new();
    for original in chain {
        let envelope = native
            .extensions
            .iter()
            .find(|envelope| {
                envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                    && envelope.evidence.derivation == [FactRef::Entity(original.id)]
            })
            .unwrap();
        let mut claim = rootlight_ir::decode_symbol_identity_claim_envelope(envelope).unwrap();
        claim.container = match original.container {
            Some(ContainerRef::Entity(parent)) => Some(ContainerRef::Entity(symbols[&parent])),
            container => container,
        };
        if let Some(ContainerRef::Entity(parent)) = claim.container {
            let Some(ContainerRef::Entity(original_parent)) = original.container else {
                unreachable!("fixture parent kind stays unchanged");
            };
            let end = 1 + parent.as_bytes().len();
            assert_eq!(claim.container_identity.first(), Some(&2));
            assert_eq!(
                &claim.container_identity[1..end],
                original_parent.as_bytes()
            );
            claim.container_identity[1..end].copy_from_slice(parent.as_bytes());
            if original.id == lexical_owner {
                // Supplemental parser captures can have another opaque lexical
                // scope identity for the same physical declaration. Its method
                // then inherits the different container identity.
                claim.container_identity = vec![2];
                claim
                    .container_identity
                    .extend_from_slice(parent.as_bytes());
                claim.container_identity.push(3);
                claim.container_identity.extend_from_slice(
                    content_hash(b"independent source-owned lexical scope").as_bytes(),
                );
            }
        }
        claim.symbol = claim.derived_symbol();
        let mut entity = original.clone();
        entity.id = claim.symbol;
        entity.container = claim.container;
        assert!(entity.evidence.derivation.is_empty());
        claims.push(
            rootlight_ir::new_symbol_identity_claim_envelope(
                &claim,
                native.generation,
                entity.provenance,
                entity.evidence.source.clone().unwrap(),
            )
            .unwrap(),
        );
        symbols.insert(original.id, entity.id);
        entities.push(entity);
    }
    let mut effects = Vec::new();
    for mut site in sites {
        site.enclosing = Some(symbols[&owner]);
        site.id = rootlight_ir::derive_occurrence_record_id(&site).unwrap();
        effects.push(site);
    }
    // Keep exactly the native supplemental closure: owners have no own
    // Definitions, and no unrelated object-shape declaration is introduced.
    native.entities = entities;
    native.occurrences = effects;
    native.relations.clear();
    native.source_mappings.clear();
    native.coverage_records.clear();
    native.diagnostics.clear();
    native
        .skipped_regions
        .retain(|gap| gap.detail == IDENTIFIER_EFFECT_DETAIL);
    native
        .extensions
        .retain(|envelope| envelope.namespace == rootlight_ir::FILE_IDENTITY_CLAIM_NAMESPACE);
    native.extensions.extend(claims);
    let producers = native
        .files
        .iter()
        .map(|file| file.provenance)
        .chain(native.entities.iter().map(|entity| entity.provenance))
        .chain(native.occurrences.iter().map(|site| site.provenance))
        .chain(native.skipped_regions.iter().map(|gap| gap.provenance))
        .collect::<BTreeSet<_>>();
    native
        .provenance
        .retain(|producer| producers.contains(&producer.id));
    let original = native
        .entities
        .iter()
        .find(|entity| entity.id == symbols[&owner])
        .unwrap();
    assert_eq!(original.kind, EntityKind::Method);
    let current = project
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == original.kind
                && entity.language == original.language
                && entity.canonical_name == original.canonical_name
                && entity.qualified_name == original.qualified_name
                && entity.evidence.source == original.evidence.source
        })
        .collect::<Vec<_>>();
    assert_eq!(current.len(), 1);
    assert_ne!(original.id, current[0].id);
    assert!(
        native
            .occurrences
            .iter()
            .all(|site| site.role != OccurrenceRole::Definition)
    );
    rootlight_ir::validate_ir_document(
        &native,
        &rootlight_ir::IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    native
}

#[test]
fn deep_value_loads_keep_lexical_targets_and_dynamic_member_uncertainty() {
    let source = "function scan(samples, active) { let local = samples; consume(local[0].active, active); active += 1; return local; }";
    let (native, project) = source_project_refinement_fixture("typescript", source);
    let refined = crate::refinement::retain_structural_occurrences(
        project,
        &[native],
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    let output = crate::apply_bounded_resolution(
        refined,
        ResolutionLimits::default(),
        ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED)),
        &deadline(),
    )
    .unwrap();
    let at = |context: &str, name: &str, role| {
        let offset = source.find(context).unwrap() + context.find(name).unwrap();
        let sites: Vec<_> = output
            .occurrences
            .iter()
            .filter(|o| {
                o.role == role
                    && o.source.span().start_byte() == u64::try_from(offset).unwrap()
                    && o.source.span().end_byte() == u64::try_from(offset + name.len()).unwrap()
            })
            .collect();
        assert_eq!(sites.len(), 1, "{context} {role:?}");
        sites[0]
    };
    let parameter = at("samples, active)", "active", OccurrenceRole::Definition);
    let local = at("let local", "local", OccurrenceRole::Definition);
    for (marker, name, role, definition) in [
        ("local[0]", "local", OccurrenceRole::Read, local),
        ("return local", "local", OccurrenceRole::Read, local),
        (", active);", "active", OccurrenceRole::Read, parameter),
        ("active +=", "active", OccurrenceRole::Read, parameter),
        ("active +=", "active", OccurrenceRole::Write, parameter),
    ] {
        let value = at(marker, name, role);
        assert!(matches!(
            definition.target,
            OccurrenceTarget::Resolved { .. }
        ));
        assert_eq!(value.target, definition.target);
    }
    let member = at("].active", "active", OccurrenceRole::Read);
    assert!(matches!(member.target, OccurrenceTarget::Unresolved { .. }));
    assert!(
        output
            .skipped_regions
            .iter()
            .any(|gap| gap.source == member.source
                && gap.detail == "ecmascript-member-value-binding-unavailable")
    );
    rootlight_ir::validate_ir_document(
        &output,
        &rootlight_ir::IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
}

#[test]
fn identifier_effect_owners_reuse_retained_project_declarations() {
    for language in ["typescript", "javascript"] {
        for method in ["set", "replace"] {
            let (source, native, project) = identifier_effect_owner_fixture(language, method);
            let effects = identifier_effect_sites(&native);
            assert_eq!(effects.len(), 2);
            let expected_definitions = project
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .cloned()
                .collect::<Vec<_>>();
            let expected_claims = project
                .extensions
                .iter()
                .filter(|envelope| {
                    envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                })
                .cloned()
                .collect::<Vec<_>>();
            let refined = crate::refinement::retain_structural_occurrences(
                project.clone(),
                std::slice::from_ref(&native),
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            )
            .unwrap();
            assert_eq!(
                refined.entities, project.entities,
                "{language}/{method}: an effect must not import a second owner declaration"
            );
            assert_eq!(
                refined
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition)
                    .cloned()
                    .collect::<Vec<_>>(),
                expected_definitions
            );
            assert_eq!(
                refined
                    .extensions
                    .iter()
                    .filter(|envelope| {
                        envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                    })
                    .cloned()
                    .collect::<Vec<_>>(),
                expected_claims
            );
            for effect in effects {
                let original_owner = native
                    .entities
                    .iter()
                    .find(|entity| Some(entity.id) == effect.enclosing)
                    .unwrap();
                assert_eq!(original_owner.kind, EntityKind::Method);
                assert_eq!(original_owner.canonical_name, method);
                let preferred = project
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == original_owner.kind
                            && entity.language == original_owner.language
                            && entity.canonical_name == original_owner.canonical_name
                            && entity.qualified_name == original_owner.qualified_name
                            && entity.evidence.source == original_owner.evidence.source
                    })
                    .collect::<Vec<_>>();
                assert_eq!(preferred.len(), 1);
                let mut expected = effect.clone();
                expected.enclosing = Some(preferred[0].id);
                expected.id = rootlight_ir::derive_occurrence_record_id(&expected).unwrap();
                assert!(refined.occurrences.contains(&expected));
                assert!(
                    refined
                        .skipped_regions
                        .contains(identifier_effect_gap(&native, effect))
                );
            }
            let imported_start =
                u64::try_from(source.find(&format!("{method} as external")).unwrap()).unwrap();
            let import = |document: &NormalizedIrDocument| {
                assert_eq!(
                    document.files.len(),
                    1,
                    "the './peer' module is absent from this fixture"
                );
                let file = &document.files[0];
                let suffix = if language == "typescript" { "ts" } else { "js" };
                assert_eq!(file.path, format!("src/input.{suffix}"));
                assert_eq!(file.content_hash, content_hash(source.as_bytes()));
                let span = SourceSpan::new(
                    file.id,
                    imported_start,
                    imported_start + u64::try_from(method.len()).unwrap(),
                )
                .unwrap();
                let mut sites = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.source.span() == span
                            && site.syntax_kind == format!("{language}.import_name.reference")
                            && matches!(
                                site.role,
                                OccurrenceRole::Reference | OccurrenceRole::ImportUse
                            )
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                sites.sort_unstable_by_key(|site| site.role);
                assert_eq!(sites.len(), 2);
                assert_eq!(
                    sites.iter().map(|site| site.role).collect::<BTreeSet<_>>(),
                    BTreeSet::from([OccurrenceRole::Reference, OccurrenceRole::ImportUse])
                );
                for site in &sites {
                    assert_eq!(
                        site.target,
                        OccurrenceTarget::Unresolved {
                            text_hash: content_hash(method.as_bytes())
                        }
                    );
                    assert_eq!(site.syntactic_text_hash, content_hash(method.as_bytes()));
                    assert_eq!(site.source.content_hash(), file.content_hash);
                    assert_eq!(site.source.generation(), document.generation);
                    assert_eq!(
                        rootlight_ir::derive_occurrence_record_id(site).unwrap(),
                        site.id
                    );
                    let producer = document
                        .provenance
                        .iter()
                        .find(|record| record.id == site.provenance)
                        .unwrap();
                    assert_ne!(producer.producer.name(), "rootlight-resolve");
                }
                let gaps = document
                    .skipped_regions
                    .iter()
                    .filter(|gap| {
                        gap.source.span() == span
                            && gap.detail == "ecmascript-import-name-target-unavailable"
                    })
                    .collect::<Vec<_>>();
                assert_eq!(gaps.len(), 1);
                assert_eq!(gaps[0].source, sites[0].source);
                assert_eq!(gaps[0].provenance, sites[0].provenance);
                assert_eq!(gaps[0].domain, rootlight_ir::FactDomain::Relations);
                assert_eq!(
                    gaps[0].reason,
                    rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                );
                assert_eq!(gaps[0].evidence.source.as_ref(), Some(&sites[0].source));
                (sites, (*gaps[0]).clone())
            };
            let original_import = import(&project);
            assert_eq!(import(&refined), original_import);
            let resolve = |document| {
                crate::apply_bounded_resolution(
                    document,
                    ResolutionLimits::default(),
                    ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED)),
                    &deadline(),
                )
                .unwrap()
            };
            let before = resolve(project);
            let after = resolve(refined);
            assert_eq!(import(&before), original_import);
            assert_eq!(import(&after), original_import);
            rootlight_ir::validate_ir_document(
                &before,
                &rootlight_ir::IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .unwrap();
            rootlight_ir::validate_ir_document(
                &after,
                &rootlight_ir::IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .unwrap();
        }
    }
}

#[test]
fn identifier_effect_owner_reconciliation_remaps_associated_edges_and_preserves_quota() {
    let (_, mut native, project) = identifier_effect_owner_fixture("typescript", "set");
    let effect = identifier_effect_sites(&native)
        .into_iter()
        .find(|site| site.role == OccurrenceRole::Write)
        .unwrap()
        .clone();
    let module = native
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .unwrap();
    let mut relation = rootlight_ir::RelationRecord {
        id: rootlight_ids::FactId::from_bytes([0; 20]),
        repository: native.repository,
        generation: native.generation,
        subject: RelationEndpoint::Occurrence(effect.id),
        predicate: RelationPredicate::DependsOn,
        object: RelationEndpoint::Entity(module.id),
        confidence: effect.confidence,
        evidence_kind: rootlight_ir::EvidenceKind::Derived,
        provenance: effect.provenance,
        evidence: effect.evidence.clone(),
    };
    relation.evidence.derivation.push(FactRef::Fact(effect.id));
    relation.id = derive_relation_record_id(&relation).unwrap();
    native.relations.push(relation.clone());
    rootlight_ir::validate_ir_document(
        &native,
        &rootlight_ir::IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let mut limits = rootlight_ir::IrLimits::default();
    limits.max_entities = project.entities.len();
    let refined = crate::refinement::retain_structural_occurrences(
        project.clone(),
        std::slice::from_ref(&native),
        &limits,
        &deadline(),
    )
    .unwrap();
    assert_eq!(refined.entities, project.entities);
    let sites = identifier_effect_sites(&refined)
        .into_iter()
        .filter(|site| site.role == effect.role && site.source == effect.source)
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 1);
    assert_ne!(sites[0].enclosing, effect.enclosing);
    let mut expected = relation.clone();
    expected.subject = RelationEndpoint::Occurrence(sites[0].id);
    expected.evidence.derivation = vec![FactRef::Fact(sites[0].id)];
    expected.id = derive_relation_record_id(&expected).unwrap();
    assert!(refined.relations.contains(&expected));
    assert!(!refined.relations.contains(&relation));
    assert!(
        refined
            .skipped_regions
            .contains(identifier_effect_gap(&native, &effect))
    );
    rootlight_ir::validate_ir_document(&refined, &limits, &ExtensionSupport::default()).unwrap();
    let repeated = crate::refinement::retain_structural_occurrences(
        refined.clone(),
        &[native],
        &limits,
        &deadline(),
    )
    .unwrap();
    assert_eq!(repeated, refined);
}

#[test]
fn identifier_effect_owner_reconciliation_preserves_ambiguous_contexts() {
    let (_, native, mut project) = identifier_effect_owner_fixture("typescript", "set");
    let current = project
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "set")
        .unwrap()
        .clone();
    let mut producer = project
        .provenance
        .iter()
        .find(|producer| producer.id == current.provenance)
        .unwrap()
        .clone();
    producer.build_context =
        BuildContextIdentity::new(content_hash(b"alternate effect owner context"));
    producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
    let envelope = project
        .extensions
        .iter()
        .find(|envelope| {
            envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && envelope.evidence.derivation == [FactRef::Entity(current.id)]
        })
        .unwrap();
    let mut claim = rootlight_ir::decode_symbol_identity_claim_envelope(envelope).unwrap();
    claim.build_context_discriminator = producer.build_context.digest().as_bytes().to_vec();
    claim.symbol = claim.derived_symbol();
    let mut alternative = current;
    alternative.id = claim.symbol;
    alternative.provenance = producer.id;
    project.extensions.push(
        rootlight_ir::new_symbol_identity_claim_envelope(
            &claim,
            project.generation,
            producer.id,
            alternative.evidence.source.clone().unwrap(),
        )
        .unwrap(),
    );
    project.entities.push(alternative);
    project.provenance.push(producer);
    rootlight_ir::validate_ir_document(
        &project,
        &rootlight_ir::IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let refined = crate::refinement::retain_structural_occurrences(
        project,
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    for effect in identifier_effect_sites(&native) {
        assert!(refined.occurrences.contains(effect));
    }
    rootlight_ir::validate_ir_document(
        &refined,
        &rootlight_ir::IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
}

#[test]
fn identifier_effect_owner_reconciliation_rejects_invalid_identity_claims() {
    let (_, original, baseline) = identifier_effect_owner_fixture("typescript", "set");
    for corrupt_native in [false, true] {
        let mut native = original.clone();
        let mut project = baseline.clone();
        let owner = if corrupt_native {
            identifier_effect_sites(&native)[0].enclosing.unwrap()
        } else {
            project
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "set")
                .unwrap()
                .id
        };
        let document = if corrupt_native {
            &mut native
        } else {
            &mut project
        };
        let envelope = document
            .extensions
            .iter_mut()
            .find(|envelope| {
                envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                    && envelope.evidence.derivation == [FactRef::Entity(owner)]
            })
            .unwrap();
        envelope.payload = "{".to_owned();
        assert!(matches!(
            crate::refinement::retain_structural_occurrences(
                project,
                &[native],
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            ),
            Err(FirstSliceError::Identity)
        ));
    }
}

#[test]
fn identifier_effect_owner_reconciliation_keeps_dependent_identity_graphs() {
    let (_, mut native, project) = identifier_effect_owner_fixture("typescript", "set");
    let effect = identifier_effect_sites(&native)
        .into_iter()
        .find(|site| site.role == OccurrenceRole::Write)
        .unwrap()
        .clone();
    let module = native
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .unwrap();
    let mut relation = rootlight_ir::RelationRecord {
        id: rootlight_ids::FactId::from_bytes([0; 20]),
        repository: native.repository,
        generation: native.generation,
        subject: RelationEndpoint::Occurrence(effect.id),
        predicate: RelationPredicate::DependsOn,
        object: RelationEndpoint::Entity(module.id),
        confidence: effect.confidence,
        evidence_kind: rootlight_ir::EvidenceKind::Derived,
        provenance: effect.provenance,
        evidence: effect.evidence.clone(),
    };
    relation.id = derive_relation_record_id(&relation).unwrap();
    let mut extra = identifier_effect_gap(&native, &effect).clone();
    extra.detail = "fixture-effect-dependent-coverage".to_owned();
    extra.domain = rootlight_ir::FactDomain::Occurrences;
    extra.evidence.derivation = vec![FactRef::Fact(relation.id)];
    extra.id = rootlight_ir::derive_skipped_region_id(&extra).unwrap();
    native.relations.push(relation.clone());
    native.skipped_regions.push(extra.clone());
    rootlight_ir::validate_ir_document(
        &native,
        &rootlight_ir::IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let refined = crate::refinement::retain_structural_occurrences(
        project,
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    for effect in identifier_effect_sites(&native) {
        assert!(refined.occurrences.contains(effect));
    }
    assert!(refined.relations.contains(&relation));
    assert!(refined.skipped_regions.contains(&extra));
    rootlight_ir::validate_ir_document(
        &refined,
        &rootlight_ir::IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
}

#[test]
fn dotted_member_assignment_retains_uncertainty_through_deep_refinement() {
    let source = concat!(
        "export let slot = 0;\n",
        "export function reset(state, next) {\n",
        "    state.nested.slot = next;\n",
        "    return state.nested.slot;\n",
        "}\n",
        "export class Box {\n",
        "    nested = { slot: 0 };\n",
        "    resetThis(next) {\n",
        "        this.nested.slot = next;\n",
        "        return this.nested.slot;\n",
        "    }\n",
        "}\n",
    );
    for language in ["typescript", "javascript"] {
        let (native, project) = source_project_refinement_fixture(language, source);
        let label = format!("{language}.unproved_member_assign_write.reference");
        let detail = "ecmascript-member-effect-binding-and-legality-unavailable";
        let effects = native
            .occurrences
            .iter()
            .filter(|site| site.syntax_kind == label)
            .collect::<Vec<_>>();
        assert_eq!(effects.len(), 2);
        assert!(
            !project
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Write)
        );
        let proofs = [
            ("state.nested.slot = next", "reset"),
            ("this.nested.slot = next", "resetThis"),
        ]
        .map(|(assignment, owner)| {
            let start = source.find(assignment).unwrap();
            let name_start = start + assignment.find("slot").unwrap();
            let effect = *effects
                .iter()
                .find(|site| {
                    site.source.span().start_byte() == u64::try_from(name_start).unwrap()
                        && site.source.span().end_byte()
                            == u64::try_from(name_start + "slot".len()).unwrap()
                })
                .unwrap();
            let evidence = effect.evidence.source.as_ref().unwrap().span();
            assert_eq!(evidence.start_byte(), u64::try_from(start).unwrap());
            assert_eq!(
                evidence.end_byte(),
                u64::try_from(start + assignment.len()).unwrap()
            );
            let gap = native
                .skipped_regions
                .iter()
                .find(|gap| gap.detail == detail && gap.source == effect.source)
                .unwrap();
            let ordinary = project
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span() == effect.source.span()
                })
                .unwrap()
                .clone();
            (owner, effect, gap, ordinary)
        });
        let mut tampered = native.clone();
        let wrong = tampered
            .skipped_regions
            .iter_mut()
            .find(|gap| gap.detail == detail && gap.source == proofs[0].1.source)
            .unwrap();
        wrong.detail = IDENTIFIER_EFFECT_DETAIL.to_owned();
        wrong.id = rootlight_ir::derive_skipped_region_id(wrong).unwrap();
        assert!(matches!(
            crate::refinement::retain_structural_occurrences(
                project.clone(),
                std::slice::from_ref(&tampered),
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            ),
            Err(FirstSliceError::Identity)
        ));
        let refined = crate::refinement::retain_structural_occurrences(
            project,
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        let final_document = crate::apply_bounded_resolution(
            refined,
            ResolutionLimits::default(),
            ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED)),
            &deadline(),
        )
        .unwrap();
        assert_eq!(
            final_document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Write)
                .count(),
            proofs.len()
        );
        for (owner, effect, gap, ordinary) in proofs {
            let actual = final_document
                .occurrences
                .iter()
                .find(|site| site.role == OccurrenceRole::Write && site.source == effect.source)
                .unwrap();
            assert_eq!(actual.syntax_kind, label);
            assert_eq!(actual.target, effect.target);
            assert!(matches!(actual.target, OccurrenceTarget::Unresolved { .. }));
            assert_eq!(actual.evidence, effect.evidence);
            assert!(final_document.occurrences.contains(&ordinary));
            assert!(final_document.skipped_regions.contains(gap));
            assert!(final_document.entities.iter().any(|entity| {
                Some(entity.id) == actual.enclosing && entity.canonical_name == owner
            }));
            assert!(!final_document.relations.iter().any(|edge| {
                edge.subject == RelationEndpoint::Occurrence(actual.id)
                    && matches!(
                        edge.predicate,
                        RelationPredicate::Reads
                            | RelationPredicate::Writes
                            | RelationPredicate::RefersTo
                    )
            }));
        }
        rootlight_ir::validate_ir_document(
            &final_document,
            &rootlight_ir::IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

#[test]
fn identifier_effects_survive_real_project_refinement_and_final_resolution() {
    for language in ["typescript", "javascript"] {
        let (native, project) =
            source_project_refinement_fixture(language, IDENTIFIER_EFFECT_SOURCE);
        let effects = identifier_effect_sites(&native);
        assert_eq!(effects.len(), 9);
        assert!(identifier_effect_sites(&project).is_empty());
        assert_eq!(
            native
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == IDENTIFIER_EFFECT_DETAIL)
                .count(),
            5
        );
        let ordinary = project
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && effects
                        .iter()
                        .any(|effect| effect.source.span() == site.source.span())
            })
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(ordinary.len(), 5);
        assert!(
            ordinary
                .iter()
                .all(|site| matches!(site.target, OccurrenceTarget::Resolved { .. }))
        );
        let refined = crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        let final_document = crate::apply_bounded_resolution(
            refined,
            ResolutionLimits::default(),
            ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED)),
            &deadline(),
        )
        .unwrap();
        for effect in effects {
            let reference = ordinary
                .iter()
                .find(|site| site.source == effect.source)
                .unwrap();
            let matching: Vec<_> = final_document
                .occurrences
                .iter()
                .filter(|site| site.source == effect.source && site.role == effect.role)
                .collect();
            assert_eq!(matching.len(), 1);
            let proved = matching[0];
            assert_eq!(proved.target, reference.target);
            assert_eq!(
                proved.evidence.derivation,
                vec![rootlight_ir::FactRef::Fact(reference.id)]
            );
            assert!(!final_document.occurrences.contains(effect));
            assert!(
                !final_document
                    .skipped_regions
                    .contains(identifier_effect_gap(&native, effect))
            );
            let predicate = if effect.role == OccurrenceRole::Read {
                RelationPredicate::Reads
            } else {
                RelationPredicate::Writes
            };
            assert!(final_document.relations.iter().any(|edge| edge.subject
                == RelationEndpoint::Occurrence(proved.id)
                && edge.predicate == predicate));
        }
        for reference in &ordinary {
            assert!(final_document.occurrences.contains(reference));
        }
        for entity in &project.entities {
            assert!(final_document.entities.contains(entity));
        }
        for definition in project
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
        {
            assert!(final_document.occurrences.contains(definition));
            assert_eq!(
                final_document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Definition
                        && site.source == definition.source)
                    .count(),
                1
            );
        }
        rootlight_ir::validate_ir_document(
            &final_document,
            &rootlight_ir::IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let repeated = crate::refinement::retain_structural_occurrences(
            final_document.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        assert_eq!(repeated, final_document);
    }
}

#[test]
fn identifier_effect_gap_retention_preserves_per_role_project_precedence() {
    for language in ["typescript", "javascript"] {
        let (native, baseline) =
            partial_identifier_effect_fixture(language, IDENTIFIER_EFFECT_SOURCE);
        let pair = identifier_effect_sites(&native)
            .into_iter()
            .filter(|site| site.syntax_kind.contains("_add_"))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(pair.len(), 2);
        let gap = identifier_effect_gap(&native, &pair[0]);
        for roles in [
            vec![OccurrenceRole::Read],
            vec![OccurrenceRole::Write],
            vec![OccurrenceRole::Read, OccurrenceRole::Write],
        ] {
            let mut project = baseline.clone();
            let variable = project
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Variable && entity.canonical_name == "local"
                })
                .unwrap();
            let mut preferred = Vec::new();
            for effect in &pair {
                if roles.contains(&effect.role) {
                    let mut site = effect.clone();
                    site.target = OccurrenceTarget::Resolved {
                        symbol: variable.id,
                    };
                    site.provenance = variable.provenance;
                    site.syntax_kind = "fixture.project.identifier_effect".to_owned();
                    site.evidence = rootlight_ir::FactEvidence {
                        source: Some(site.source.clone()),
                        derivation: Vec::new(),
                    };
                    site.id = rootlight_ir::derive_occurrence_record_id(&site).unwrap();
                    preferred.push(site);
                }
            }
            project.occurrences.extend(preferred.clone());
            let refined = crate::refinement::retain_structural_occurrences(
                project,
                std::slice::from_ref(&native),
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            )
            .unwrap();
            for site in &preferred {
                assert!(refined.occurrences.contains(site));
            }
            for effect in &pair {
                assert_eq!(
                    refined.occurrences.contains(effect),
                    !roles.contains(&effect.role)
                );
            }
            assert_eq!(refined.skipped_regions.contains(gap), roles.len() == 1);
            rootlight_ir::validate_ir_document(
                &refined,
                &rootlight_ir::IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .unwrap();
        }
    }
}

#[test]
fn identifier_effect_retention_rejects_malformed_or_missing_source_certificates() {
    for language in ["typescript", "javascript"] {
        let (original, project) =
            partial_identifier_effect_fixture(language, IDENTIFIER_EFFECT_SOURCE);
        let effect = identifier_effect_sites(&original)
            .into_iter()
            .find(|site| site.syntax_kind.contains("_assign_write"))
            .unwrap();
        let gap_id = identifier_effect_gap(&original, effect).id;
        for mutation in [
            "missing",
            "wrong_full",
            "wrong_domain",
            "wrong_reason",
            "cross_role_dependency",
            "wrong_role",
            "wrong_language",
        ] {
            let mut native = original.clone();
            if mutation == "missing" {
                native.skipped_regions.retain(|gap| gap.id != gap_id);
            } else if matches!(mutation, "wrong_role" | "wrong_language") {
                let site = native
                    .occurrences
                    .iter_mut()
                    .find(|site| site.id == effect.id)
                    .unwrap();
                if mutation == "wrong_role" {
                    site.role = OccurrenceRole::Read;
                } else {
                    site.syntax_kind = site.syntax_kind.replacen(
                        if language == "typescript" {
                            "typescript."
                        } else {
                            "javascript."
                        },
                        if language == "typescript" {
                            "javascript."
                        } else {
                            "typescript."
                        },
                        1,
                    );
                }
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            } else {
                let gap = native
                    .skipped_regions
                    .iter_mut()
                    .find(|gap| gap.id == gap_id)
                    .unwrap();
                match mutation {
                    "wrong_full" => gap.evidence.source = Some(gap.source.clone()),
                    "wrong_domain" => gap.domain = rootlight_ir::FactDomain::Occurrences,
                    "wrong_reason" => gap.reason = rootlight_ir::SkippedRegionReason::ResourceLimit,
                    "cross_role_dependency" => {
                        gap.evidence.derivation.push(FactRef::Fact(effect.id))
                    }
                    _ => unreachable!(),
                }
                gap.id = rootlight_ir::derive_skipped_region_id(gap).unwrap();
            }
            assert!(
                matches!(
                    crate::refinement::retain_structural_occurrences(
                        project.clone(),
                        &[native],
                        &rootlight_ir::IrLimits::default(),
                        &deadline(),
                    ),
                    Err(FirstSliceError::Identity)
                ),
                "{language}: {mutation}"
            );
        }
        let mut native = original.clone();
        let producer = native
            .provenance
            .iter_mut()
            .find(|row| row.id == effect.provenance)
            .unwrap();
        let old = producer.id;
        producer.producer_kind = rootlight_ir::ProducerKind::Derivation;
        producer.id = rootlight_ir::derive_provenance_record_id(producer).unwrap();
        let new = producer.id;
        for site in &mut native.occurrences {
            if site.provenance == old {
                site.provenance = new;
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            }
        }
        assert!(matches!(
            crate::refinement::retain_structural_occurrences(
                project.clone(),
                &[native],
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            ),
            Err(FirstSliceError::Identity)
        ));
    }
}

fn identifier_effect_relation(
    document: &NormalizedIrDocument,
    effect: &rootlight_ir::OccurrenceRecord,
    predicate: RelationPredicate,
) -> rootlight_ir::RelationRecord {
    let variable = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "local")
        .unwrap();
    let mut relation = rootlight_ir::RelationRecord {
        id: rootlight_ids::FactId::from_bytes([0; 20]),
        repository: document.repository,
        generation: document.generation,
        subject: RelationEndpoint::Occurrence(effect.id),
        predicate,
        object: RelationEndpoint::Entity(variable.id),
        confidence: effect.confidence,
        evidence_kind: rootlight_ir::EvidenceKind::Derived,
        provenance: effect.provenance,
        evidence: effect.evidence.clone(),
    };
    relation.id = derive_relation_record_id(&relation).unwrap();
    relation
}

#[test]
fn identifier_effect_requires_exact_gap_even_with_associated_relation() {
    for language in ["typescript", "javascript"] {
        let (original, project) =
            partial_identifier_effect_fixture(language, IDENTIFIER_EFFECT_SOURCE);
        let effect = identifier_effect_sites(&original)
            .into_iter()
            .find(|site| site.syntax_kind.contains("_assign_write"))
            .unwrap();
        let gap = identifier_effect_gap(&original, effect);
        let relation = identifier_effect_relation(&original, effect, RelationPredicate::DependsOn);
        for keep_gap in [false, true] {
            let mut native = original.clone();
            native.relations.push(relation.clone());
            if !keep_gap {
                native.skipped_regions.retain(|row| row.id != gap.id);
            }
            rootlight_ir::validate_ir_document(
                &native,
                &rootlight_ir::IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .unwrap();
            let refined = crate::refinement::retain_structural_occurrences(
                project.clone(),
                &[native],
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            );
            if keep_gap {
                let refined = refined.unwrap();
                assert!(refined.relations.contains(&relation));
                assert!(refined.skipped_regions.contains(gap));
            } else {
                assert!(matches!(refined, Err(FirstSliceError::Identity)));
            }
        }
    }
}

#[test]
fn identifier_effect_retention_rejects_target_edges_with_valid_gap() {
    for language in ["typescript", "javascript"] {
        let (original, project) =
            partial_identifier_effect_fixture(language, IDENTIFIER_EFFECT_SOURCE);
        for effect in identifier_effect_sites(&original)
            .into_iter()
            .filter(|site| site.syntax_kind.contains("_add_"))
        {
            for predicate in [
                RelationPredicate::Reads,
                RelationPredicate::Writes,
                RelationPredicate::RefersTo,
                RelationPredicate::Calls,
                RelationPredicate::DispatchCandidate,
            ] {
                let mut native = original.clone();
                native
                    .relations
                    .push(identifier_effect_relation(&original, effect, predicate));
                assert!(
                    native
                        .skipped_regions
                        .contains(identifier_effect_gap(&original, effect))
                );
                rootlight_ir::validate_ir_document(
                    &native,
                    &rootlight_ir::IrLimits::default(),
                    &ExtensionSupport::default(),
                )
                .unwrap();
                assert!(
                    matches!(
                        crate::refinement::retain_structural_occurrences(
                            project.clone(),
                            &[native],
                            &rootlight_ir::IrLimits::default(),
                            &deadline(),
                        ),
                        Err(FirstSliceError::Identity)
                    ),
                    "{language}: {:?}: {predicate:?}",
                    effect.role
                );
            }
        }
    }
}

#[test]
fn identifier_effect_direct_parser_cannot_resurrect_superseded_peer_role() {
    for language in ["typescript", "javascript"] {
        let (original, baseline) =
            partial_identifier_effect_fixture(language, IDENTIFIER_EFFECT_SOURCE);
        let pair = identifier_effect_sites(&original)
            .into_iter()
            .filter(|site| site.syntax_kind.contains("_add_"))
            .collect::<Vec<_>>();
        let read = pair
            .iter()
            .copied()
            .find(|site| site.role == OccurrenceRole::Read)
            .unwrap();
        let write = pair
            .iter()
            .copied()
            .find(|site| site.role == OccurrenceRole::Write)
            .unwrap();
        let variable = baseline
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "local")
            .unwrap();
        let mut preferred = read.clone();
        preferred.target = OccurrenceTarget::Resolved {
            symbol: variable.id,
        };
        preferred.provenance = variable.provenance;
        preferred.syntax_kind = "fixture.project.identifier_effect".to_owned();
        preferred.evidence = rootlight_ir::FactEvidence {
            source: Some(preferred.source.clone()),
            derivation: Vec::new(),
        };
        preferred.id = rootlight_ir::derive_occurrence_record_id(&preferred).unwrap();
        let mut project = baseline.clone();
        project.occurrences.push(preferred.clone());
        let retained = crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&original),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        assert!(retained.occurrences.contains(&preferred));
        assert!(retained.occurrences.contains(write));
        assert!(!retained.occurrences.contains(read));
        for mutation in ["peer_parent", "rule"] {
            let mut native = original.clone();
            let mut producer = native
                .provenance
                .iter()
                .find(|row| row.id == write.provenance)
                .unwrap()
                .clone();
            if mutation == "peer_parent" {
                producer.derivation_parents = vec![FactRef::Fact(read.id)];
            } else {
                producer.rule = Some("fixture-identifier-effect-derivation".to_owned());
            }
            producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
            let mut gap = identifier_effect_gap(&original, write).clone();
            gap.provenance = producer.id;
            gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
            let changed = native
                .occurrences
                .iter_mut()
                .find(|site| site.id == write.id)
                .unwrap();
            changed.provenance = producer.id;
            changed.id = rootlight_ir::derive_occurrence_record_id(changed).unwrap();
            native.provenance.push(producer);
            native.skipped_regions.push(gap);
            rootlight_ir::validate_ir_document(
                &native,
                &rootlight_ir::IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .unwrap();
            assert!(
                matches!(
                    crate::refinement::retain_structural_occurrences(
                        project.clone(),
                        &[native],
                        &rootlight_ir::IrLimits::default(),
                        &deadline(),
                    ),
                    Err(FirstSliceError::Identity)
                ),
                "{language}: {mutation}"
            );
        }
    }
}

#[test]
fn identifier_effect_gap_retention_checks_quotas_and_cancellation() {
    let (native, project) =
        partial_identifier_effect_fixture("typescript", IDENTIFIER_EFFECT_SOURCE);
    let original_project = project.clone();
    let original_native = native.clone();
    for skipped in [false, true] {
        let mut limits = rootlight_ir::IrLimits::default();
        if skipped {
            limits.max_skipped_regions = project.skipped_regions.len();
        } else {
            limits.max_occurrences = project.occurrences.len();
        }
        let error = crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &limits,
            &deadline(),
        )
        .unwrap_err();
        assert!(
            matches!(error, FirstSliceError::ResourceLimit { resource, .. }
                if resource == if skipped { FirstSliceResource::SkippedRegions } else { FirstSliceResource::Occurrences }
            ),
            "{error:?}"
        );
    }
    let cancelled = Cancellation::new();
    cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(matches!(
        crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &cancelled,
        ),
        Err(FirstSliceError::Cancelled(_))
    ));
    assert_eq!(project, original_project);
    assert_eq!(native, original_native);
}

#[test]
fn identifier_effect_gap_retention_ignores_unrelated_name_full_and_provenance() {
    for language in ["typescript", "javascript"] {
        let (original, project) =
            partial_identifier_effect_fixture(language, IDENTIFIER_EFFECT_SOURCE);
        let effect = identifier_effect_sites(&original)
            .into_iter()
            .find(|site| site.syntax_kind.contains("_assign_write"))
            .unwrap();
        let original_gap = identifier_effect_gap(&original, effect);
        for mutation in ["name", "full", "generation", "provenance"] {
            let mut native = original.clone();
            let mut unrelated = original_gap.clone();
            match mutation {
                "name" => {
                    let source = &unrelated.source;
                    unrelated.source = SourceRef::new(
                        source.repository(),
                        source.generation(),
                        SourceSpan::new(
                            source.span().file(),
                            source.span().start_byte() + 1,
                            source.span().end_byte(),
                        )
                        .unwrap(),
                        source.content_hash(),
                        None,
                    );
                }
                "full" => {
                    let source = unrelated.evidence.source.as_ref().unwrap();
                    unrelated.evidence.source = Some(SourceRef::new(
                        source.repository(),
                        source.generation(),
                        SourceSpan::new(
                            source.span().file(),
                            source.span().start_byte(),
                            source.span().end_byte() - 1,
                        )
                        .unwrap(),
                        source.content_hash(),
                        None,
                    ));
                }
                "generation" => {
                    let generation = rootlight_ids::GenerationId::from_bytes([175; 20]);
                    unrelated.generation = generation;
                    let source = &unrelated.source;
                    unrelated.source = SourceRef::new(
                        source.repository(),
                        generation,
                        source.span(),
                        source.content_hash(),
                        None,
                    );
                    let full = unrelated.evidence.source.as_ref().unwrap();
                    unrelated.evidence.source = Some(SourceRef::new(
                        full.repository(),
                        generation,
                        full.span(),
                        full.content_hash(),
                        None,
                    ));
                }
                "provenance" => {
                    let mut producer = native
                        .provenance
                        .iter()
                        .find(|row| row.id == effect.provenance)
                        .unwrap()
                        .clone();
                    producer.rule = Some("fixture-independent-parser-source".to_owned());
                    producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
                    unrelated.provenance = producer.id;
                    native.provenance.push(producer);
                }
                _ => unreachable!(),
            }
            unrelated.id = rootlight_ir::derive_skipped_region_id(&unrelated).unwrap();
            native.skipped_regions.push(unrelated.clone());
            let refined = crate::refinement::retain_structural_occurrences(
                project.clone(),
                &[native],
                &rootlight_ir::IrLimits::default(),
                &deadline(),
            )
            .unwrap();
            assert!(
                !refined.skipped_regions.contains(&unrelated),
                "{language}: {mutation}"
            );
            assert!(refined.skipped_regions.contains(original_gap));
            assert!(refined.occurrences.contains(effect));
        }
    }
}

pub(crate) mod member_calls;

// The project lane keeps its ordinary access Reference while native update roles
// retain one shared source-backed uncertainty gap through final name resolution.
#[test]
fn dotted_member_updates_retain_both_unresolved_roles_through_deep_refinement() {
    let source = concat!(
        "// λ😀 terminal geometry\n",
        "export let count = 0;\n",
        "export function run(state) {\n",
        "++state.nested.count; state.nested.count++;\n",
        "--state.nested.count; state.nested.count--;\n",
        "make()['nested'].count++; (state.nested).count++;\n",
        "state.nested.count &&= 1; state.nested.count = 1;\n",
        "}\n",
        "export class Base { count = 0; }\n",
        "export class Box extends Base {\n",
        "runThis() { this.count++; }\n",
        "runSuper() { ++super.count; }\n",
        "}\n",
    );
    for language in ["typescript", "javascript"] {
        let (native, project) = source_project_refinement_fixture(language, source);
        let update_label = |label: &str| {
            label.starts_with(&format!("{language}.unproved_member_"))
                && label != format!("{language}.unproved_member_assign_write.reference")
        };
        let effects = native
            .occurrences
            .iter()
            .filter(|site| update_label(&site.syntax_kind))
            .collect::<Vec<_>>();
        assert_eq!(effects.len(), 12);
        assert!(
            !project
                .occurrences
                .iter()
                .any(|site| update_label(&site.syntax_kind))
        );
        let detail = "ecmascript-member-effect-binding-and-legality-unavailable";
        assert_eq!(
            native
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == detail)
                .count(),
            7
        );
        let ordinary = project
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && effects
                        .iter()
                        .any(|effect| effect.source.span() == site.source.span())
            })
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(ordinary.len(), 6);
        let mut tampered = native.clone();
        let first = effects[0];
        let wrong = tampered
            .skipped_regions
            .iter_mut()
            .find(|gap| gap.detail == detail && gap.source == first.source)
            .unwrap();
        wrong.detail = IDENTIFIER_EFFECT_DETAIL.to_owned();
        wrong.id = rootlight_ir::derive_skipped_region_id(wrong).unwrap();
        assert!(matches!(
            crate::refinement::retain_structural_occurrences(
                project.clone(),
                std::slice::from_ref(&tampered),
                &rootlight_ir::IrLimits::default(),
                &deadline()
            ),
            Err(FirstSliceError::Identity)
        ));
        let refined = crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        let final_document = crate::apply_bounded_resolution(
            refined,
            ResolutionLimits::default(),
            ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED)),
            &deadline(),
        )
        .unwrap();
        assert_eq!(
            final_document
                .occurrences
                .iter()
                .filter(|site| update_label(&site.syntax_kind))
                .count(),
            12
        );
        for effect in effects {
            let actual = final_document
                .occurrences
                .iter()
                .find(|site| {
                    site.syntax_kind == effect.syntax_kind
                        && site.role == effect.role
                        && site.source == effect.source
                })
                .unwrap();
            let original_owner = native
                .entities
                .iter()
                .find(|entity| Some(entity.id) == effect.enclosing)
                .unwrap();
            let owner = final_document
                .entities
                .iter()
                .find(|entity| Some(entity.id) == actual.enclosing)
                .unwrap();
            assert!(matches!(
                owner.canonical_name.as_str(),
                "run" | "runThis" | "runSuper"
            ));
            assert_eq!(owner.kind, original_owner.kind);
            assert_eq!(owner.language, original_owner.language);
            assert_eq!(owner.canonical_name, original_owner.canonical_name);
            assert_eq!(owner.qualified_name, original_owner.qualified_name);
            assert_eq!(owner.evidence.source, original_owner.evidence.source);
            let mut expected = effect.clone();
            expected.enclosing = actual.enclosing;
            expected.id = rootlight_ir::derive_occurrence_record_id(&expected).unwrap();
            assert_eq!(actual, &expected);
            assert!(
                matches!(actual.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == actual.syntactic_text_hash)
            );
            assert!(actual.evidence.derivation.is_empty());
            let gap = native
                .skipped_regions
                .iter()
                .find(|gap| {
                    gap.source == effect.source
                        && gap.evidence == effect.evidence
                        && gap.provenance == effect.provenance
                        && gap.detail == detail
                })
                .unwrap();
            assert!(final_document.skipped_regions.contains(gap));
            assert!(!final_document.relations.iter().any(|edge| edge.subject
                == RelationEndpoint::Occurrence(actual.id)
                || edge.object == RelationEndpoint::Occurrence(actual.id)));
        }
        for reference in ordinary {
            assert!(final_document.occurrences.contains(&reference));
        }
        rootlight_ir::validate_ir_document(
            &final_document,
            &rootlight_ir::IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

// Native eager compound effects keep one source-backed uncertainty witness while
// project access References continue through their independent refinement lane.
#[test]
fn dotted_member_compounds_retain_both_unresolved_roles_through_deep_refinement() {
    let operators = [
        ("+=", "add"),
        ("-=", "subtract"),
        ("*=", "multiply"),
        ("/=", "divide"),
        ("%=", "remainder"),
        ("**=", "exponent"),
        ("<<=", "shift_left"),
        (">>=", "shift_right"),
        (">>>=", "shift_unsigned"),
        ("&=", "bit_and"),
        ("^=", "bit_xor"),
        ("|=", "bit_or"),
    ];
    let mut source = String::from(
        "// λ😀 geometry\nexport let value = 0;\nexport function run(state, next, key) {\n",
    );
    for (token, _) in operators {
        source.push_str(&format!("state.deep.value {token} next;\n"));
    }
    source.push_str(concat!(
        "state.deep.value &&= next; state.deep.value ||= next; state.deep.value ??= next;\n",
        "make()['deep'].value += next; (state.deep)[key] += next; (state.deep).value += next;\n",
        "state.deep.value = next; state.deep.value++; value += next;\n}\n",
        "export class Base { buffer = ''; }\nexport class Box extends Base {\n",
        "runThis(text) { this.buffer += text; }\nrunSuper(text) { super.buffer -= text; }\n}\n",
    ));
    for language in ["typescript", "javascript"] {
        let (native, project) = source_project_refinement_fixture(language, &source);
        let compound_label = |label: &str| {
            operators.iter().any(|(_, operator)| {
                ["write", "read"].iter().any(|action| {
                    label == format!("{language}.unproved_member_{operator}_{action}.reference")
                })
            })
        };
        let effects = native
            .occurrences
            .iter()
            .filter(|site| compound_label(&site.syntax_kind))
            .collect::<Vec<_>>();
        assert_eq!(effects.len(), 28);
        assert!(
            !project
                .occurrences
                .iter()
                .any(|site| compound_label(&site.syntax_kind))
        );
        let detail = "ecmascript-member-effect-binding-and-legality-unavailable";
        assert_eq!(
            native
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == detail)
                .count(),
            16
        );
        let ordinary = project
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && effects
                        .iter()
                        .any(|effect| effect.source.span() == site.source.span())
            })
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(ordinary.len(), 14);
        let first = effects[0];
        for missing in [false, true] {
            let mut tampered = native.clone();
            let position = tampered
                .skipped_regions
                .iter()
                .position(|gap| gap.detail == detail && gap.source == first.source)
                .unwrap();
            if missing {
                tampered.skipped_regions.remove(position);
            } else {
                let wrong = &mut tampered.skipped_regions[position];
                wrong.detail = IDENTIFIER_EFFECT_DETAIL.to_owned();
                wrong.id = rootlight_ir::derive_skipped_region_id(wrong).unwrap();
            }
            assert!(matches!(
                crate::refinement::retain_structural_occurrences(
                    project.clone(),
                    std::slice::from_ref(&tampered),
                    &rootlight_ir::IrLimits::default(),
                    &deadline()
                ),
                Err(FirstSliceError::Identity)
            ));
        }
        let refined = crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        let final_document = crate::apply_bounded_resolution(
            refined,
            ResolutionLimits::default(),
            ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED)),
            &deadline(),
        )
        .unwrap();
        assert_eq!(
            final_document
                .occurrences
                .iter()
                .filter(|site| compound_label(&site.syntax_kind))
                .count(),
            28
        );
        for effect in effects {
            let actual = final_document
                .occurrences
                .iter()
                .find(|site| {
                    site.syntax_kind == effect.syntax_kind
                        && site.role == effect.role
                        && site.source == effect.source
                })
                .unwrap();
            let original_owner = native
                .entities
                .iter()
                .find(|entity| Some(entity.id) == effect.enclosing)
                .unwrap();
            let owner = final_document
                .entities
                .iter()
                .find(|entity| Some(entity.id) == actual.enclosing)
                .unwrap();
            assert!(matches!(
                owner.canonical_name.as_str(),
                "run" | "runThis" | "runSuper"
            ));
            assert_eq!(owner.kind, original_owner.kind);
            assert_eq!(owner.language, original_owner.language);
            assert_eq!(owner.canonical_name, original_owner.canonical_name);
            assert_eq!(owner.qualified_name, original_owner.qualified_name);
            assert_eq!(owner.evidence.source, original_owner.evidence.source);
            let mut expected = effect.clone();
            expected.enclosing = actual.enclosing;
            expected.id = rootlight_ir::derive_occurrence_record_id(&expected).unwrap();
            assert_eq!(actual, &expected);
            assert!(
                matches!(actual.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == actual.syntactic_text_hash)
            );
            assert!(actual.evidence.derivation.is_empty());
            let gap = native
                .skipped_regions
                .iter()
                .find(|gap| {
                    gap.source == effect.source
                        && gap.evidence == effect.evidence
                        && gap.provenance == effect.provenance
                        && gap.detail == detail
                })
                .unwrap();
            assert!(final_document.skipped_regions.contains(gap));
            assert!(!final_document.relations.iter().any(|edge| edge.subject
                == RelationEndpoint::Occurrence(actual.id)
                || edge.object == RelationEndpoint::Occurrence(actual.id)));
        }
        for reference in ordinary {
            assert!(final_document.occurrences.contains(&reference));
        }
        rootlight_ir::validate_ir_document(
            &final_document,
            &rootlight_ir::IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

#[test]
fn computed_member_effects_survive_refinement_with_their_separate_key_references() {
    let text = "// λ😀 byte geometry\n\
        export function run(state, key, rhs) {\n\
        state[key] = rhs;\n\
        state[key].slot += rhs;\n\
        delete state[key];\n\
        delete state.deep[key].slot;\n\
        }\n";
    let write = [OccurrenceRole::Write];
    let read_write = [OccurrenceRole::Read, OccurrenceRole::Write];
    let operations = [
        ("state[key] = rhs", "state[key]", &write[..]),
        ("state[key].slot += rhs", "slot", &read_write[..]),
        ("delete state[key]", "state[key]", &write[..]),
        ("delete state.deep[key].slot", "slot", &write[..]),
    ];
    let range =
        |source: &rootlight_ir::SourceRef| source.span().start_byte()..source.span().end_byte();
    let written = |start: usize, part: &str| {
        u64::try_from(start).unwrap()..u64::try_from(start + part.len()).unwrap()
    };
    let detail = "ecmascript-member-effect-binding-and-legality-unavailable";

    for language in ["typescript", "javascript"] {
        let (native, project) = source_project_refinement_fixture(language, text);
        let refined = crate::refinement::retain_structural_occurrences(
            project.clone(),
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        let document = crate::apply_bounded_resolution(
            refined,
            ResolutionLimits::default(),
            ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED)),
            &deadline(),
        )
        .unwrap();

        for (operation, anchor, roles) in operations {
            let start = text.find(operation).unwrap();
            let whole = written(start, operation);
            let anchor_range = written(start + operation.find(anchor).unwrap(), anchor);
            let key = written(start + operation.find("key").unwrap(), "key");
            let key_references = |frame: &NormalizedIrDocument| {
                frame
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference
                            && range(&site.source) == key
                            && site.syntactic_text_hash == content_hash(b"key")
                    })
                    .count()
            };
            assert_eq!(key_references(&project), 1, "{language}: {operation}");
            assert_eq!(key_references(&document), 1, "{language}: {operation}");
            assert_ne!(key, anchor_range);

            let effects = document
                .occurrences
                .iter()
                .filter(|site| {
                    range(&site.source) == anchor_range
                        && matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Write)
                })
                .collect::<Vec<_>>();
            assert_eq!(effects.len(), roles.len(), "{language}: {operation}");
            let [gap] = document
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == detail && range(&gap.source) == anchor_range)
                .collect::<Vec<_>>()[..]
            else {
                panic!("expected one effect gap for {operation}");
            };
            assert_eq!(gap.domain, IrFactDomain::Relations);
            assert_eq!(
                gap.reason,
                rootlight_ir::SkippedRegionReason::UnsupportedConstruct
            );
            assert!(native.skipped_regions.contains(gap));

            for &role in roles {
                let [site] = effects
                    .iter()
                    .copied()
                    .filter(|site| site.role == role)
                    .collect::<Vec<_>>()[..]
                else {
                    panic!("expected one {role:?} for {operation}");
                };
                let original = native
                    .occurrences
                    .iter()
                    .find(|candidate| candidate.role == role && candidate.source == site.source)
                    .unwrap();
                let owner = document
                    .entities
                    .iter()
                    .find(|owner| Some(owner.id) == site.enclosing)
                    .unwrap();
                assert_eq!(owner.canonical_name, "run");
                let mut expected = original.clone();
                expected.enclosing = site.enclosing;
                expected.id = rootlight_ir::derive_occurrence_record_id(&expected).unwrap();
                assert_eq!(site, &expected);
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { text_hash }
                    if text_hash == site.syntactic_text_hash)
                );
                let full = site.evidence.source.as_ref().unwrap();
                assert_eq!(range(full), whole);
                assert_eq!(full.span().file(), site.file);
                assert_eq!(full.content_hash(), site.source.content_hash());
                assert_eq!(site.evidence, gap.evidence);
                assert_eq!(site.provenance, gap.provenance);
                assert!(site.evidence.derivation.is_empty());
                assert!(
                    !document
                        .relations
                        .iter()
                        .any(|edge| edge.subject == RelationEndpoint::Occurrence(site.id)
                            || edge.object == RelationEndpoint::Occurrence(site.id))
                );
            }
        }
    }
}

#[test]
fn type_queries_preserve_module_overloads_without_global_augmentation_candidates() {
    struct ObservedProject {
        inner: Arc<dyn FirstSliceProjectAnalyzer>,
        documents: Arc<Mutex<Vec<NormalizedIrDocument>>>,
    }

    impl FirstSliceProjectAnalyzer for ObservedProject {
        fn provider_identity(&self) -> ContentHash {
            self.inner.provider_identity()
        }

        fn analyze(
            &self,
            request: FirstSliceProjectAnalysisRequest<'_>,
            cancellation: &Cancellation,
        ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
            let output = self.inner.analyze(request, cancellation)?;
            self.documents
                .lock()
                .unwrap()
                .extend(output.documents.iter().cloned());
            Ok(output)
        }
    }

    fn target_identities(
        document: &NormalizedIrDocument,
        site: &rootlight_ir::OccurrenceRecord,
    ) -> Vec<String> {
        let symbols = match &site.target {
            OccurrenceTarget::Resolved { symbol } => std::slice::from_ref(symbol),
            OccurrenceTarget::Candidates { symbols, .. } => symbols.as_slice(),
            OccurrenceTarget::Unresolved { .. } => &[],
        };
        let mut identities = symbols
            .iter()
            .map(|symbol| {
                let entity = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == *symbol)
                    .unwrap();
                let mut definitions = document
                    .occurrences
                    .iter()
                    .filter(|definition| {
                        definition.role == OccurrenceRole::Definition
                            && definition.target == (OccurrenceTarget::Resolved { symbol: *symbol })
                            && definition.file == site.file
                            && definition.source.content_hash() == site.source.content_hash()
                    })
                    .map(|definition| {
                        let span = definition.source.span();
                        (span.start_byte(), span.end_byte())
                    })
                    .collect::<Vec<_>>();
                definitions.sort_unstable();
                definitions.dedup();
                format!(
                    "{:?}:{}:{definitions:?}",
                    entity.kind, entity.canonical_name
                )
            })
            .collect::<Vec<_>>();
        identities.sort_unstable();
        identities
    }

    fn inspect(document: &NormalizedIrDocument, producer: &NormalizedIrDocument, source: &str) {
        let file = document
            .files
            .iter()
            .find(|file| file.path == "scope.d.ts")
            .unwrap();
        assert_eq!(file.byte_length, u64::try_from(source.len()).unwrap());
        assert_eq!(file.content_hash, content_hash(source.as_bytes()));
        let mut failures = Vec::new();
        for (name, kind, count, declaration) in [
            (
                "choose",
                EntityKind::Function,
                3,
                "export declare function ",
            ),
            (
                "encode",
                EntityKind::Function,
                2,
                "export declare function ",
            ),
            ("once", EntityKind::Function, 1, "export declare function "),
            ("ambientOnly", EntityKind::Variable, 1, "  const "),
        ] {
            let prefix = format!("{declaration}{name}");
            let mut expected = source
                .match_indices(&prefix)
                .map(|(start, _)| {
                    let start = u64::try_from(start + declaration.len()).unwrap();
                    let end = start + u64::try_from(name.len()).unwrap();
                    format!("{kind:?}:{name}:{:?}", vec![(start, end)])
                })
                .collect::<Vec<_>>();
            expected.sort_unstable();
            assert_eq!(
                expected.len(),
                count,
                "authored declaration count for {name}"
            );
            let query = format!("typeof {name}");
            let start = u64::try_from(source.find(&query).unwrap() + "typeof ".len()).unwrap();
            let end = start + u64::try_from(name.len()).unwrap();
            let locate = |frame: &NormalizedIrDocument| {
                frame
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference
                            && site.file == file.id
                            && site.source.span().start_byte() == start
                            && site.source.span().end_byte() == end
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let before = locate(producer);
            let after = locate(document);
            let pre_resolver = before
                .iter()
                .map(|site| {
                    format!(
                        "{:?} => {:?}",
                        site.target,
                        target_identities(producer, site)
                    )
                })
                .collect::<Vec<_>>();
            let actual = after
                .iter()
                .map(|site| {
                    format!(
                        "{:?} => {:?}",
                        site.target,
                        target_identities(document, site)
                    )
                })
                .collect::<Vec<_>>();
            let correct = after.len() == 1 && {
                let site = &after[0];
                let shape = match &site.target {
                    OccurrenceTarget::Resolved { .. } => count == 1,
                    OccurrenceTarget::Candidates {
                        symbols,
                        total_count,
                        completeness,
                    } => {
                        count > 1
                            && symbols.len() == count
                            && *total_count == u64::try_from(count).unwrap()
                            && *completeness == CoverageStatus::Complete
                    }
                    OccurrenceTarget::Unresolved { .. } => false,
                };
                shape
                    && site.source.content_hash() == content_hash(source.as_bytes())
                    && target_identities(document, site) == expected
            };
            if before.len() != 1 || !correct {
                failures.push(format!(
                    "typeof {name} [{start},{end}): expected={expected:?}; pre_resolver={pre_resolver:?}; stored_after_resolver={actual:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    let source = concat!(
        "export declare function choose(value: string): string;\n",
        "export declare function choose(value: number): number;\n",
        "export declare function choose(value: boolean): boolean;\n",
        "export declare function encode(value: string): string;\n",
        "export declare function encode(value: number): number;\n",
        "export declare function once(value: string): string;\n",
        "type Chosen = typeof choose;\n",
        "type Encoded = typeof encode;\n",
        "type Single = typeof once;\n",
        "type Ambient = typeof ambientOnly;\n",
        "declare global {\n",
        "  const choose: unknown;\n",
        "  const encode: unknown;\n",
        "  const once: unknown;\n",
        "  const ambientOnly: number;\n",
        "}\n",
    );
    let fixture = durable_test_tempdir();
    fs::write(fixture.path().join("scope.d.ts"), source).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let documents = Arc::new(Mutex::new(Vec::new()));
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::new(ObservedProject {
                inner: super::typescript_computed_methods::source_project_with_producer(
                    "rootlight-project-semantics",
                ),
                documents: documents.clone(),
            }),
            &deadline(),
        )
        .unwrap()
    };
    let mut service = open();
    let receipt = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.ends_with("-fallback")),
        "TypeScript project analysis must complete without fallback"
    );
    let producer = documents.lock().unwrap().clone();
    let [producer] = producer.as_slice() else {
        panic!(
            "one real project document must be observed: {}",
            producer.len()
        );
    };
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    inspect(snapshot.document(), producer, source);
    drop(snapshot);
    drop(service);
    let reopened = open();
    let snapshot = reopened
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    inspect(snapshot.document(), producer, source);
}

#[test]
fn native_calls_keep_dynamic_and_exact_sites_in_their_written_argument_callback() {
    let source = concat!(
        "export function target() {}
",
        "export class Task {}
",
        "export function outer(receiver: any) {
",
        "  const tasks: Array<(value?: unknown) => void> = [];
",
        "  tasks.push((value = receiver.defaultValue()) => { receiver.run(); target(); });
",
        "  tasks.push(() => { const initialized = receiver.onlyMember(); });
",
        "  receiver.finish();
",
        "}
",
    );
    let callback = "(value = receiver.defaultValue()) => { receiver.run(); target(); }";
    let fixture = durable_test_tempdir();
    let path = fixture.path().join("calls.ts");
    fs::write(&path, source).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::new(SourceCallsProject { omit_calls: false }),
            &deadline(),
        )
        .unwrap()
    };
    let mut service = open();
    let indexed = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    let verify = |service: &FirstSliceService, generation, contents: &str, body: &str| {
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let at = |callee: &str| {
            let start = u64::try_from(contents.rfind(callee).unwrap()).unwrap();
            let end = start + u64::try_from(callee.len()).unwrap();
            let sites = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::CallSite
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                })
                .collect::<Vec<_>>();
            let [site] = sites.as_slice() else {
                panic!("expected an exact CallSite for {callee}: {sites:?}");
            };
            *site
        };
        let dynamic = if contents.contains("receiver.runAgain") {
            at("receiver.runAgain")
        } else {
            at("receiver.run")
        };
        assert!(matches!(
            dynamic.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        let owner = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == dynamic.enclosing)
            .expect("the dynamic site is owned by the written callback");
        let span = owner.evidence.source.as_ref().unwrap().span();
        let lo = usize::try_from(span.start_byte()).unwrap();
        let hi = usize::try_from(span.end_byte()).unwrap();
        assert_eq!(owner.kind, EntityKind::Closure);
        assert_eq!(&contents[lo..hi], body);

        // A native member CallSite can survive a partial project response with
        // the surrounding declaration as its provisional owner.
        let mut partial = document.clone();
        let outer = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "outer")
            .unwrap();
        let retained = partial
            .occurrences
            .iter_mut()
            .find(|site| site.id == dynamic.id)
            .unwrap();
        retained.enclosing = Some(outer.id);
        retained.id = rootlight_ir::derive_occurrence_record_id(retained).unwrap();
        let original_id = retained.id;
        crate::ecmascript_argument_calls::bind(
            &mut partial,
            &BTreeMap::from([(
                dynamic.file,
                crate::ecmascript_argument_calls::ArgumentCallOwners {
                    content: dynamic.source.content_hash(),
                    sites: vec![(dynamic.source.span(), span)],
                },
            )]),
            &IrLimits::default(),
            &deadline(),
        )
        .unwrap();
        let repaired = partial
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::CallSite && site.source == dynamic.source)
            .unwrap();
        assert_ne!(repaired.id, original_id);
        assert_eq!(repaired.enclosing, Some(owner.id));
        assert_eq!(repaired.target, dynamic.target);
        assert!(!partial.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&repaired.source)
        }));

        for callee in ["receiver.defaultValue", "receiver.finish"] {
            assert_ne!(at(callee).enclosing, Some(owner.id), "{callee}");
        }
        let isolated = at("receiver.onlyMember");
        assert!(matches!(
            isolated.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        let isolated_owner = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == isolated.enclosing)
            .unwrap();
        assert_eq!(isolated_owner.kind, EntityKind::Closure);
        let source = isolated_owner.evidence.source.as_ref().unwrap().span();
        let start = usize::try_from(source.start_byte()).unwrap();
        let end = usize::try_from(source.end_byte()).unwrap();
        assert_eq!(
            &contents[start..end],
            "() => { const initialized = receiver.onlyMember(); }"
        );

        let site = at("target");
        assert_eq!(site.enclosing, Some(owner.id));
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("target retains its exact binding");
        };
        for subject in [
            RelationEndpoint::Occurrence(site.id),
            RelationEndpoint::Entity(owner.id),
        ] {
            assert!(document.relations.iter().any(|edge| {
                edge.subject == subject
                    && edge.object == RelationEndpoint::Entity(symbol)
                    && edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
        let matches_caller = |edge: &RelationRecord| {
            edge.subject == RelationEndpoint::Entity(owner.id)
                && edge.object == RelationEndpoint::Entity(symbol)
                && edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source)
        };
        let mut late = document.clone();
        late.relations.retain(|edge| !matches_caller(edge));
        let confirmed = BTreeMap::from([(
            site.file,
            crate::ecmascript_argument_calls::ArgumentCallOwners {
                content: site.source.content_hash(),
                sites: vec![(site.source.span(), span)],
            },
        )]);
        for _ in 0..2 {
            crate::ecmascript_argument_calls::complete_typescript_calls(
                &mut late,
                &confirmed,
                &IrLimits::default(),
                &deadline(),
            )
            .unwrap();
            assert!(late.occurrences.iter().any(|candidate| candidate == site));
            assert_eq!(
                late.relations
                    .iter()
                    .filter(|edge| matches_caller(edge))
                    .count(),
                1
            );
            assert!(!late.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&dynamic.source)
            }));
        }
        owner.id
    };
    let original = verify(&service, indexed.generation, source, callback);
    let edited = source.replace("receiver.run", "receiver.runAgain");
    let edited_body = callback.replace("receiver.run", "receiver.runAgain");
    fs::write(&path, &edited).unwrap();
    let edit = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    let changed = verify(&service, edit.generation, &edited, &edited_body);
    assert_ne!(original, changed);
    fs::write(&path, source).unwrap();
    let restored = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(
        verify(&service, restored.generation, source, callback),
        original
    );
    drop(service);
    let mut service = open();
    assert_eq!(
        verify(&service, restored.generation, source, callback),
        original
    );
    assert_eq!(
        service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
            .generation,
        restored.generation,
    );
}

#[test]
fn native_calls_keep_written_owners_for_construction_and_indexed_invocation() {
    const SOURCE: &str = concat!(
        "declare function register(...callbacks: Array<() => unknown>): void;\n",
        "export class Task {}\n",
        "export function setup(receiver: any, items: Array<() => unknown>) {\n",
        "  register(() => new Task(), () => new receiver.Factory(), () => items[0]());\n",
        "}\n",
    );
    let fixture = durable_test_tempdir();
    let path = fixture.path().join("entry.ts");
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::new(SourceCallsProject { omit_calls: false }),
            &deadline(),
        )
        .unwrap()
    };
    let verify = |service: &FirstSliceService, generation, input: &str, member: &str| {
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let dynamic = format!("receiver.{member}");
        let mut owners = BTreeSet::new();
        for (callee, body, exact) in [
            ("Task", "() => new Task()".to_owned(), true),
            (dynamic.as_str(), format!("() => new {dynamic}()"), false),
            ("items[0]", "() => items[0]()".to_owned(), false),
        ] {
            let start = u64::try_from(input.rfind(callee).unwrap()).unwrap();
            let end = start + u64::try_from(callee.len()).unwrap();
            let sites = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::CallSite
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                })
                .collect::<Vec<_>>();
            let [site] = sites.as_slice() else {
                panic!("expected one call for {callee}: {sites:?}");
            };
            let owner = document
                .entities
                .iter()
                .find(|entity| Some(entity.id) == site.enclosing)
                .unwrap();
            let owner_span = owner.evidence.source.as_ref().unwrap().span();
            assert_eq!(owner.kind, EntityKind::Closure);
            let owner_start = usize::try_from(owner_span.start_byte()).unwrap();
            let owner_end = usize::try_from(owner_span.end_byte()).unwrap();
            assert_eq!(&input[owner_start..owner_end], body);
            assert!(owners.insert(owner.id));
            let exact_edges = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.evidence.source.as_ref() == Some(&site.source)
                })
                .map(|edge| (edge.subject, edge.object))
                .collect::<BTreeSet<_>>();
            if exact {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("expected the unique class construction: {site:?}");
                };
                assert!(document.entities.iter().any(|entity| {
                    entity.id == symbol
                        && entity.kind == EntityKind::Class
                        && entity.canonical_name == "Task"
                }));
                assert_eq!(
                    exact_edges,
                    BTreeSet::from([
                        (
                            RelationEndpoint::Occurrence(site.id),
                            RelationEndpoint::Entity(symbol)
                        ),
                        (
                            RelationEndpoint::Entity(owner.id),
                            RelationEndpoint::Entity(symbol)
                        ),
                    ])
                );
            } else {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
                assert!(exact_edges.is_empty());
            }
        }
        owners
    };
    let index = |service: &mut FirstSliceService, input: &str| {
        fs::write(&path, input).unwrap();
        service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
            .generation
    };
    let mut service = open();
    let original = index(&mut service, SOURCE);
    let unchanged_owners = verify(&service, original, SOURCE, "Factory");
    let edited = SOURCE.replace("receiver.Factory", "receiver.Loader");
    let changed = index(&mut service, &edited);
    assert_ne!(
        verify(&service, changed, &edited, "Loader"),
        unchanged_owners
    );
    let restored = index(&mut service, SOURCE);
    assert_eq!(
        verify(&service, restored, SOURCE, "Factory"),
        unchanged_owners
    );
    drop(service);
    let mut service = open();
    assert_eq!(
        verify(&service, restored, SOURCE, "Factory"),
        unchanged_owners
    );
    assert_eq!(
        service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
            .generation,
        restored,
    );
}

#[test]
fn native_calls_follow_a_private_snapshot_to_its_only_written_callback() {
    const SOURCE: &str = concat!(
        "const queue: Array<() => void> = [];\n",
        "export function step() {}\n",
        "export function other() {}\n",
        "export function add() { queue.push(() => step()); }\n",
        "export function flush() {\n",
        "  const snapshot = queue.slice(0);\n",
        "  queue.length = 0;\n",
        "  for (let index = 0; index < snapshot.length; index++) { snapshot[index](); }\n",
        "}\n",
    );
    let edited = SOURCE.replace(
        "queue.push(() => step());",
        "queue.push(() => step()); queue.push(() => other());",
    );
    let fixture = durable_test_tempdir();
    let path = fixture.path().join("calls.ts");
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::new(SourceCallsProject { omit_calls: false }),
            &deadline(),
        )
        .unwrap()
    };
    let verify = |service: &FirstSliceService, generation, input: &str, unique: bool| {
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let operand = "snapshot[index]";
        let begin = u64::try_from(input.find(operand).unwrap()).unwrap();
        let end = begin + u64::try_from(operand.len()).unwrap();
        let sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == begin
                    && site.source.span().end_byte() == end
            })
            .collect::<Vec<_>>();
        let [site] = sites.as_slice() else {
            panic!("one physical call operand: {sites:?}");
        };
        let calls = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&site.source)
            })
            .collect::<Vec<_>>();
        if !unique {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(calls.is_empty());
            return;
        }
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("expected the one written closure: {site:?}");
        };
        let target = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(target.kind, EntityKind::Closure);
        let source = target.evidence.source.as_ref().unwrap();
        let start = usize::try_from(source.span().start_byte()).unwrap();
        let end = usize::try_from(source.span().end_byte()).unwrap();
        assert_eq!(&input[start..end], "() => step()");
        let owner = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        assert_eq!(owner.canonical_name, "flush");
        for subject in [
            RelationEndpoint::Occurrence(site.id),
            RelationEndpoint::Entity(owner.id),
        ] {
            let count = calls
                .iter()
                .filter(|edge| {
                    edge.subject == subject && edge.object == RelationEndpoint::Entity(symbol)
                })
                .count();
            assert_eq!(count, 1);
        }
        assert_eq!(calls.len(), 2);
        assert!(document.skipped_regions.iter().all(|gap| {
            gap.source != site.source
                || gap.detail != "ecmascript-invocation-binding-and-dispatch-unavailable"
        }));
    };
    let mut service = open();
    for (input, unique) in [(SOURCE, true), (edited.as_str(), false), (SOURCE, true)] {
        fs::write(&path, input).unwrap();
        let receipt = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        verify(&service, receipt.generation, input, unique);
        drop(service);
        service = open();
        verify(&service, receipt.generation, input, unique);
        assert_eq!(
            service
                .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
                .unwrap()
                .generation,
            receipt.generation,
        );
    }
}

#[test]
fn javascript_constructor_reuses_its_written_initializer_definition_after_refinement() {
    let source = concat!(
        "var Monitoring = Monitoring || (function() {\n",
        "  var BuildResult = function () { return {}; };\n",
        "  var result = new BuildResult();\n",
        "  return result;\n",
        "})();\n",
    );
    let edited = source.replacen("var BuildResult", "var OtherResult", 1);
    let fixture = durable_test_tempdir();
    let path = fixture.path().join("monitor.js");
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            member_calls::source_project(Arc::new(std::sync::atomic::AtomicUsize::new(0))),
            &deadline(),
        )
        .unwrap()
    };
    let mut service = open();
    for (input, exact) in [(source, true), (&edited, false), (source, true)] {
        fs::write(&path, input).unwrap();
        let indexed = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let document = service
            .loaded_generation_snapshot(indexed.generation)
            .unwrap();
        let document = document.document();
        let span = |position: usize| u64::try_from(position).unwrap();
        let operand = span(source.rfind("BuildResult").unwrap());
        let target = span(source.rfind("function").unwrap());
        let at = |start, role| {
            document
                .occurrences
                .iter()
                .find(|row| row.role == role && row.source.span().start_byte() == start)
        };
        let call = at(operand, OccurrenceRole::CallSite).unwrap();
        let reference = at(operand, OccurrenceRole::Reference).unwrap();
        if exact {
            let definition = at(target, OccurrenceRole::Definition).unwrap();
            assert_eq!(
                definition.syntax_kind,
                "javascript.bound_function_keyword.definition"
            );
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("expected written initializer: {definition:?}");
            };
            let OccurrenceTarget::Resolved { symbol: variable } = reference.target else {
                panic!("expected written Variable: {reference:?}");
            };
            assert_eq!(call.target, definition.target);
            assert_ne!(variable, symbol);
            let declared = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Function
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|extent| extent.span().start_byte() == target)
                })
                .collect::<Vec<_>>();
            assert_eq!(declared.len(), 1);
            assert_eq!(declared[0].tier, AnalysisTier::TierB);
            assert_eq!(
                declared[0].container,
                Some(rootlight_ir::ContainerRef::Entity(variable))
            );
            let calls = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(call.id)
                        && edge.predicate == RelationPredicate::Calls
                })
                .collect::<Vec<_>>();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].object, RelationEndpoint::Entity(symbol));
            assert_eq!(calls[0].evidence.source.as_ref(), Some(&call.source));
        } else {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            assert!(!document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&call.source)
            }));
        }
        service = open();
    }
}
