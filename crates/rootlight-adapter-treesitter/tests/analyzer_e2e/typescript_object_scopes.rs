//! Native object boundaries preserve written TypeScript method identities.
//! Declaration-free objects remain outside legacy callable identity positions,
//! while required source-shape evidence retains their exact carriers.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, FactRef, LexicalEvidenceKind, NormalizedIrDocument};

const CASE: LanguageCase = LanguageCase {
    path: "types/test/object-scopes.ts",
    generated: false,
    ..CASES[5]
};
const METHOD: &str = "render(value) { return value }";
const BLOCKS_BEFORE: &str = concat!(
    "{ consume({ render(value) { return value } }); }\n",
    "{ consume({ render(value) { return value } }); }\n",
);
const BLOCKS_AFTER: &str = concat!(
    "consume({});\n",
    "{ consume({}); consume({ render(value) { return value } }); }\n",
    "consume({});\n",
    "{ consume({ render(value) { return value } }); consume({}); }\n",
);
const LAMBDAS_BEFORE: &str = concat!(
    "const makers = [\n",
    "  () => { consume({ render(value) { return value } }); },\n",
    "  () => { consume({ render(value) { return value } }); }\n",
    "];\n",
);
const LAMBDAS_AFTER: &str = concat!(
    "const makers = [\n",
    "  () => { consume({}); consume({ render(value) { return value } }); },\n",
    "  () => { consume({ render(value) { return value } }); consume({}); }\n",
    "];\n",
);
const BUDGET_SOURCE: &str = concat!(
    "const makers = [\n",
    "  () => {\n",
    "    consume({ render(value) { return 1 }, render(value) { return 2 } });\n",
    "    consume({}); consume({ render(value) { return value } });\n",
    "  },\n",
    "  () => { consume({ render(value) { return value } }); consume({}); }\n",
    "];\n",
);

fn native_output(bytes: &[u8]) -> (Fixture, ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let fixture = Fixture::new(CASE, bytes);
    let budget = limits();
    let input = request(&fixture.snapshot, &fixture.source, CASE, &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let result = analyze(
        &analyzer(&native, CASE),
        &input,
        &ExtensionSupport::default(),
    );
    validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    (fixture, parsed, result)
}

fn definition(document: &NormalizedIrDocument, span: SourceSpan) -> &rootlight_ir::EntityRecord {
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == span)
        .collect::<Vec<_>>();
    assert_eq!(
        definitions.len(),
        1,
        "one retained written definition at {span:?}"
    );
    assert_eq!(
        definitions[0].source.content_hash(),
        document.files[0].content_hash
    );
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("a retained written definition resolves to its own entity")
    };
    document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap()
}

fn method_owners(
    fixture: &Fixture,
    result: &AnalysisOutput,
    source: &str,
    utf16: bool,
) -> Vec<(SymbolId, SymbolId)> {
    let physical = |offset: usize| {
        u64::try_from(if utf16 {
            2 + source[..offset].encode_utf16().count() * 2
        } else {
            offset
        })
        .unwrap()
    };
    let span = |start, end| {
        SourceSpan::new(fixture.source.span().file(), physical(start), physical(end)).unwrap()
    };
    let document = result.document();
    assert_eq!(
        document.files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    assert_eq!(
        document.files[0].content_hash,
        fixture.source.content_hash()
    );
    let mut owners = Vec::new();
    for (offset, _) in source.match_indices(METHOD) {
        let declaration = span(offset, offset + METHOD.len());
        let method = definition(document, span(offset, offset + 6));
        assert_eq!(method.kind, EntityKind::Method);
        assert_eq!(method.canonical_name, "render");
        assert_eq!(method.evidence.source.as_ref().unwrap().span(), declaration);
        assert_eq!(
            method.evidence.source.as_ref().unwrap().content_hash(),
            fixture.source.content_hash()
        );
        let parameter_span = span(offset + 7, offset + 12);
        let parameter = definition(document, parameter_span);
        assert_eq!(parameter.kind, EntityKind::Parameter);
        assert_eq!(parameter.canonical_name, "value");
        assert_eq!(parameter.container, Some(ContainerRef::Entity(method.id)));
        assert_eq!(
            parameter.evidence.source.as_ref().unwrap().span(),
            parameter_span
        );
        assert_eq!(
            parameter.evidence.source.as_ref().unwrap().content_hash(),
            fixture.source.content_hash()
        );
        assert!(document.relations.iter().any(|relation| {
            relation.predicate == RelationPredicate::Contains
                && relation.subject == RelationEndpoint::Entity(method.id)
                && relation.object == RelationEndpoint::Entity(parameter.id)
        }));
        let signatures = document
            .extensions
            .iter()
            .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            .filter_map(|envelope| {
                let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                (lexical.kind() == LexicalEvidenceKind::Signature
                    && lexical.subject() == FactRef::Entity(method.id))
                .then(|| {
                    assert!(!lexical.is_truncated());
                    (
                        lexical.text().to_owned(),
                        envelope.evidence.source.as_ref().unwrap().span(),
                    )
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            signatures,
            [("(value)".to_owned(), span(offset + 6, offset + 13))]
        );
        assert!(document.skipped_regions.iter().all(|gap| {
            gap.detail != "stable-scope-identity-unavailable" || gap.source.span() != declaration
        }));
        owners.push((method.id, parameter.id));
    }
    assert_eq!(owners.len(), 2);
    assert_ne!(owners[0].0, owners[1].0);
    assert_ne!(owners[0].1, owners[1].1);
    for entity in &document.entities {
        match entity.kind {
            EntityKind::Module
            | EntityKind::Variable
            | EntityKind::Method
            | EntityKind::Parameter => {}
            EntityKind::Struct => {
                assert_eq!(entity.canonical_name, "<object-literal>");
                assert_eq!(entity.flags, [EntityFlag::Synthetic]);
                assert_eq!(
                    entity.container,
                    Some(ContainerRef::File(fixture.source.span().file()))
                );
                let definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
                    })
                    .collect::<Vec<_>>();
                assert_eq!(definitions.len(), 1);
                assert_eq!(
                    definitions[0].syntax_kind,
                    "typescript.source_object_shape.definition"
                );
                assert_eq!(
                    Some(&definitions[0].source),
                    entity.evidence.source.as_ref()
                );
                assert_eq!(definitions[0].evidence.source, entity.evidence.source);
            }
            EntityKind::Field => {
                let Some(ContainerRef::Entity(owner)) = entity.container else {
                    panic!("written field has an object shape")
                };
                let shape = document
                    .entities
                    .iter()
                    .find(|candidate| candidate.id == owner)
                    .unwrap();
                assert_eq!(shape.kind, EntityKind::Struct);
                assert_eq!(shape.canonical_name, "<object-literal>");
                assert_eq!(shape.flags, [EntityFlag::Synthetic]);
                assert!(document.relations.iter().any(|edge| edge.predicate
                    == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(owner)
                    && edge.object == RelationEndpoint::Entity(entity.id)
                    && edge.evidence.source == entity.evidence.source));
            }
            kind => panic!("unexpected object-scope entity kind: {kind:?}"),
        }
    }
    assert!(
        !document
            .relations
            .iter()
            .any(|relation| relation.predicate == RelationPredicate::Calls)
    );
    owners
}

#[test]
fn optional_objects_and_transparent_blocks_keep_method_identities() {
    let mut epochs = Vec::new();
    for source in [BLOCKS_BEFORE, BLOCKS_AFTER] {
        let (fixture, parsed, result) = native_output(source.as_bytes());
        assert!(
            parsed
                .facts()
                .iter()
                .any(|fact| fact.syntax_kind().as_str() == "typescript.object.scope")
        );
        epochs.push(method_owners(&fixture, &result, source, false));
    }
    assert_eq!(
        epochs[0], epochs[1],
        "optional empty objects never shift either written owner"
    );
}

#[test]
fn lambda_anchors_keep_disjoint_objects_distinct() {
    let mut epochs = Vec::new();
    for source in [LAMBDAS_BEFORE, LAMBDAS_AFTER] {
        let (fixture, parsed, result) = native_output(source.as_bytes());
        let lambda_scopes = parsed
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() == "typescript.lambda.scope")
            .collect::<Vec<_>>();
        assert_eq!(lambda_scopes.len(), 2);
        epochs.push(method_owners(&fixture, &result, source, false));
    }
    assert_eq!(
        epochs[0], epochs[1],
        "object carriers do not change their distinct lambda anchors"
    );
}

#[test]
fn duplicate_methods_in_one_object_keep_identity_gaps() {
    let source = "consume({ render(value) { return 1 }, render(value) { return 2 } });\n";
    let (fixture, parsed, result) = native_output(source.as_bytes());
    let methods = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.method.declaration"
        })
        .collect::<Vec<_>>();
    assert_eq!(methods.len(), 2);
    assert!(
        result
            .document()
            .entities
            .iter()
            .all(|entity| { !matches!(entity.canonical_name.as_str(), "render" | "value") })
    );
    for method in methods {
        assert!(result.document().skipped_regions.iter().any(|gap| {
            gap.detail == "stable-scope-identity-unavailable"
                && gap.source.span() == method.span()
                && gap.source.content_hash() == fixture.source.content_hash()
        }));
    }
    assert!(
        !result
            .document()
            .relations
            .iter()
            .any(|relation| relation.predicate == RelationPredicate::Calls)
    );
}

#[test]
fn required_budget_replay_and_cancel_keep_object_owners() {
    let source = BUDGET_SOURCE;
    let native = Arc::new(provider());
    let frontend = analyzer(&native, CASE);
    let fixture = Fixture::new(CASE, source.as_bytes());
    let wide = limits();
    let input = request(&fixture.snapshot, &fixture.source, CASE, &wide);
    let required = native
        .required_syntax_fact_count(&input.to_parse_request(), &deadline())
        .unwrap();
    let full_parse = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert!(full_parse.facts().iter().any(|fact| {
        fact.syntax_kind().as_str() == "typescript.object.scope"
            && &source[usize::try_from(fact.span().start_byte()).unwrap()
                ..usize::try_from(fact.span().end_byte()).unwrap()]
                == "{}"
    }));
    let written_carriers = full_parse
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == "typescript.object.scope")
        .map(|fact| (fact.span().start_byte(), fact.span().end_byte()))
        .collect::<BTreeSet<_>>();
    assert_eq!(written_carriers.len(), 5);
    let (full, artifact) = frontend
        .analyze_and_capture(
            &input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    assert!(artifact.syntax_fact_count() > required);
    let expected = method_owners(&fixture, &full, source, false);
    let source_objects =
        super::typescript_object_fields::assert_source_object_bundles(full.document());
    assert_eq!(source_objects.len(), 5);
    assert_eq!(
        full.document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field)
            .count(),
        0
    );
    let exact = limits_with_syntax_records(required);
    let exact_input = request(&fixture.snapshot, &fixture.source, CASE, &exact);
    let exact_parse = execute_parse(
        native.as_ref(),
        &exact_input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert_eq!(
        exact_parse
            .facts()
            .iter()
            .filter(|fact| { fact.syntax_kind().as_str() == "typescript.object.scope" })
            .filter(|fact| {
                &source[usize::try_from(fact.span().start_byte()).unwrap()
                    ..usize::try_from(fact.span().end_byte()).unwrap()]
                    == "{}"
            })
            .count(),
        2,
        "empty source shapes require their exact object scopes at the fact floor"
    );
    let retained_carriers = exact_parse
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == "typescript.object.scope")
        .map(|fact| (fact.span().start_byte(), fact.span().end_byte()))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        retained_carriers, written_carriers,
        "all source shapes retain their exact object carriers at the fact floor"
    );
    let (bounded, exact_artifact) = frontend
        .analyze_and_capture(
            &exact_input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        exact_artifact
            .required_syntax_fact_count(&deadline())
            .unwrap(),
        required
    );
    assert_eq!(exact_artifact.syntax_fact_count(), required);
    assert_eq!(method_owners(&fixture, &bounded, source, false), expected);
    assert_eq!(
        super::typescript_object_fields::assert_source_object_bundles(bounded.document()),
        source_objects
    );
    assert!(
        bounded
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-extraction-limit")
    );
    let replay = frontend
        .analyze_from_artifact(
            &exact_input,
            &exact_artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(replay.document(), bounded.document());
    let successor = fixture.next_generation();
    let successor_input = request(&successor.snapshot, &successor.source, CASE, &exact);
    let rebound = frontend
        .analyze_from_artifact(
            &successor_input,
            &exact_artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(method_owners(&successor, &rebound, source, false), expected);
    assert_eq!(
        rebound.document(),
        analyze(&frontend, &successor_input, &ExtensionSupport::default()).document()
    );
    let one_short = limits_with_syntax_records(required.checked_sub(1).unwrap());
    assert!(
        matches!(frontend.prepare_artifact(&request(&fixture.snapshot, &fixture.source, CASE, &one_short), &deadline()),
        Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit }))
        if observed == required && limit == required - 1)
    );
    let cancelled = Cancellation::new();
    assert!(cancelled.cancel(CancellationReason::ClientRequest));
    assert!(
        native
            .required_syntax_fact_count(&input.to_parse_request(), &cancelled)
            .is_err()
    );
    assert!(
        frontend
            .analyze_from_artifact(
                &exact_input,
                &exact_artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &cancelled
            )
            .is_err()
    );
    assert_eq!(native.stats().checked_out_parsers, 0);
    assert_eq!(fixture.snapshot.content(), source.as_bytes());
    assert_eq!(
        method_owners(
            &fixture,
            &analyze(&frontend, &input, &ExtensionSupport::default()),
            source,
            false
        ),
        expected
    );
}

#[test]
fn utf16_methods_keep_exact_physical_sources() {
    let source = "// λ😀\r\nconsume({ render(value) { return value } });\r\nconsume({ render(value) { return value } });\r\n";
    for (encoding, little) in [("utf-16le", true), ("utf-16be", false)] {
        let mut bytes = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for unit in source.encode_utf16() {
            bytes.extend_from_slice(&if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        let native = Arc::new(provider());
        let fixture = Fixture::new(CASE, &bytes);
        let budget = limits();
        let input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(CASE),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(false);
        let result = analyze(
            &analyzer(&native, CASE),
            &input,
            &ExtensionSupport::default(),
        );
        validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(result.document().files[0].encoding, encoding);
        assert_eq!(
            result.document().files[0].content_hash,
            content_hash(&bytes)
        );
        assert_eq!(
            result.document().files[0].byte_length,
            u64::try_from(bytes.len()).unwrap()
        );
        assert_eq!(fixture.snapshot.content(), bytes);
        method_owners(&fixture, &result, source, true);
    }
}

#[test]
fn singleton_object_keeps_written_owner_at_required_capacity() {
    let source = "consume({ render(value) { return value } });\n";
    let native = Arc::new(provider());
    let frontend = analyzer(&native, CASE);
    let fixture = Fixture::new(CASE, source.as_bytes());
    let wide = limits();
    let initial = request(&fixture.snapshot, &fixture.source, CASE, &wide);
    let required = native
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let exact = limits_with_syntax_records(required);
    let offset = source.find(METHOD).unwrap();
    let span = |start, end| {
        SourceSpan::new(
            fixture.source.span().file(),
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
        .unwrap()
    };
    let declaration = span(offset, offset + METHOD.len());
    let mut epochs = Vec::new();
    for budget in [&wide, &exact] {
        let input = request(&fixture.snapshot, &fixture.source, CASE, budget);
        let (result, artifact) = frontend
            .analyze_and_capture(
                &input,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            required
        );
        validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        let document = result.document();
        assert_eq!(
            document.files[0].evidence.source.as_ref(),
            Some(&fixture.source)
        );
        assert_eq!(
            document.files[0].content_hash,
            content_hash(source.as_bytes())
        );
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Method)
                .count(),
            1
        );
        let method = definition(document, span(offset, offset + 6));
        assert_eq!(method.kind, EntityKind::Method);
        assert_eq!(method.canonical_name, "render");
        assert_eq!(method.evidence.source.as_ref().unwrap().span(), declaration);
        assert_eq!(
            method.evidence.source.as_ref().unwrap().content_hash(),
            fixture.source.content_hash()
        );
        let parameter = definition(document, span(offset + 7, offset + 12));
        assert_eq!(parameter.kind, EntityKind::Parameter);
        assert_eq!(parameter.canonical_name, "value");
        assert_eq!(parameter.container, Some(ContainerRef::Entity(method.id)));
        assert_eq!(
            parameter.evidence.source.as_ref().unwrap().span(),
            span(offset + 7, offset + 12)
        );
        assert_eq!(
            parameter.evidence.source.as_ref().unwrap().content_hash(),
            fixture.source.content_hash()
        );
        assert!(document.relations.iter().any(|relation| {
            relation.predicate == RelationPredicate::Contains
                && relation.subject == RelationEndpoint::Entity(method.id)
                && relation.object == RelationEndpoint::Entity(parameter.id)
        }));
        let signatures = document
            .extensions
            .iter()
            .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            .filter_map(|envelope| {
                let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                (lexical.kind() == LexicalEvidenceKind::Signature
                    && lexical.subject() == FactRef::Entity(method.id))
                .then(|| {
                    assert!(!lexical.is_truncated());
                    (
                        lexical.text().to_owned(),
                        envelope.evidence.source.as_ref().unwrap().span(),
                    )
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            signatures,
            [("(value)".to_owned(), span(offset + 6, offset + 13))]
        );
        assert!(document.skipped_regions.iter().all(|gap| {
            gap.detail != "stable-scope-identity-unavailable" || gap.source.span() != declaration
        }));
        let source_objects =
            super::typescript_object_fields::assert_source_object_bundles(document);
        assert_eq!(source_objects.len(), 1);
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Field)
                .count(),
            0
        );
        assert!(document.entities.iter().all(|entity| {
            matches!(
                entity.kind,
                EntityKind::Module | EntityKind::Method | EntityKind::Parameter
            ) || source_objects.contains(&entity.id)
        }));
        assert!(
            !document
                .relations
                .iter()
                .any(|relation| relation.predicate == RelationPredicate::Calls)
        );
        let replay = frontend
            .analyze_from_artifact(
                &input,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(replay.document(), result.document());
        epochs.push((method.id, parameter.id));
    }
    assert_eq!(
        epochs[0], epochs[1],
        "a singleton carrier retains exact owners at its required-fact boundary"
    );
    assert_eq!(native.stats().checked_out_parsers, 0);
    assert_eq!(fixture.snapshot.content(), source.as_bytes());
}
