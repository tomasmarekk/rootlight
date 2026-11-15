//! Shared extension preparation preserves compiler authority while charging one census.
//! Public module/key and JSX fixtures exercise real proof validation; payload work
//! remains separate from the once-only envelope-header traversal.

use super::*;
use rootlight_ir::{
    ExtensionEnvelope, SymbolIdentityClaim, TypeScriptCompilerJsxKind,
    TypeScriptProgramCaptureKind, new_symbol_identity_claim_envelope,
};
use rootlight_resolve::ResolutionRule;
use std::collections::{BTreeMap, BTreeSet};

const CLAIMS: usize = 5;
const KEY_RULE: &str = "typescript-compiler-key-v1.host-selected-programs";
const JSX_RULE: &str = "typescript-compiler-jsx-v1.host-selected-programs";
const MODULE_RULE: &str = "typescript-compiler-module-v1.host-selected-programs";

fn fixtures() -> Vec<Fixture> {
    vec![
        super::typescript_import::compiler::keys::keyed_fixture(true),
        super::typescript_jsx::fixture(TypeScriptCompilerJsxKind::Component),
        super::typescript_jsx::fixture(TypeScriptCompilerJsxKind::Intrinsic),
    ]
}

fn context() -> ResolverFactContext {
    ResolverFactContext::new(content_hash(b"shared-typescript-extension-preparation"))
}

fn claim_for(entity: &EntityRecord, build_context: ContentHash) -> SymbolIdentityClaim {
    let container = entity.container.unwrap();
    let mut container_identity = Vec::new();
    match container {
        ContainerRef::Repository(id) => {
            container_identity.push(0);
            container_identity.extend_from_slice(id.as_bytes());
        }
        ContainerRef::File(id) => {
            container_identity.push(1);
            container_identity.extend_from_slice(id.as_bytes());
        }
        ContainerRef::Entity(id) => {
            container_identity.push(2);
            container_identity.extend_from_slice(id.as_bytes());
        }
    }
    let mut claim = SymbolIdentityClaim {
        symbol: SymbolId::from_bytes([0; 20]),
        repository: entity.repository,
        language: entity.language.clone(),
        kind: entity.kind,
        container: Some(container),
        container_identity,
        declared_identity: entity.canonical_name.clone(),
        signature_discriminator: Vec::new(),
        build_context_discriminator: build_context.as_bytes().to_vec(),
    };
    claim.symbol = claim.derived_symbol();
    claim
}

fn unrelated_claims(fixture: &mut Fixture) -> Vec<ExtensionEnvelope> {
    let mut claims = Vec::new();
    for index in 0..CLAIMS {
        let id = fixture.add_entity(
            100 + u8::try_from(index).unwrap(),
            &format!("unrelated_extension_{index}"),
            fixture.primary_file,
            EntityKind::Variable,
            None,
        );
        let entity = fixture
            .document
            .entities
            .iter_mut()
            .find(|entity| entity.id == id)
            .unwrap();
        entity.language = "typescript".to_owned();
        let claim = claim_for(entity, content_hash(b"unrelated-claim-context"));
        entity.id = claim.symbol;
        claims.push(
            new_symbol_identity_claim_envelope(
                &claim,
                entity.generation,
                entity.provenance,
                entity.evidence.source.clone().unwrap(),
            )
            .unwrap(),
        );
    }
    fixture.validate();
    claims
}

fn assert_authority(document: &NormalizedIrDocument, key: bool) {
    let rules = document
        .provenance
        .iter()
        .filter_map(|record| record.rule.as_deref())
        .collect::<BTreeSet<_>>();
    if key {
        assert!(rules.contains(MODULE_RULE) && rules.contains(KEY_RULE));
        assert!(!document.skipped_regions.iter().any(|gap| matches!(
            gap.detail.as_str(),
            "typescript-computed-key-identity-unavailable"
                | "typescript-module-import-build-context-unverified"
                | "unresolved-import-target"
        )));
    } else {
        assert!(rules.contains(JSX_RULE));
        assert!(
            !document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "jsx-runtime-and-component-binding-unavailable")
        );
    }
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
}

#[test]
fn unrelated_identity_claim_growth_pays_one_header_pass_and_retained_payload_work() {
    for mut fixture in fixtures() {
        let key =
            fixture.document.extensions.iter().any(|envelope| {
                envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE
            });
        let claims = unrelated_claims(&mut fixture);
        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
        let before = engine
            .estimate_work(&fixture.document, &cancellation)
            .unwrap();
        let expected = engine
            .apply(fixture.document.clone(), context(), &cancellation)
            .unwrap();
        assert_authority(&expected.document, key);
        let mut grown = fixture.document;
        grown.extensions.extend(claims.iter().cloned());
        validate_ir_document(&grown, &IrLimits::default(), &ExtensionSupport::default()).unwrap();
        let after = engine.estimate_work(&grown, &cancellation).unwrap();
        let payload = if key {
            0
        } else {
            claims
                .iter()
                .map(|claim| claim.payload.len().div_ceil(4096))
                .sum::<usize>()
        };
        assert_eq!(
            after.required - before.required,
            CLAIMS + payload,
            "one added header per claim; existing JSX payload charges remain real work"
        );
        let applied = engine
            .apply(grown.clone(), context(), &cancellation)
            .unwrap();
        assert_eq!(applied.batch, expected.batch);
        assert_authority(&applied.document, key);
        let (bounded, estimate) = engine
            .apply_document_bounded(grown.clone(), context(), &cancellation)
            .unwrap();
        assert_eq!(estimate, after);
        assert_eq!(bounded, applied.document);
        assert_eq!(
            engine
                .apply_document(grown, context(), &cancellation)
                .unwrap(),
            bounded
        );
        let ids = claims.iter().map(|claim| claim.id).collect::<BTreeSet<_>>();
        let mut normalized = applied.document;
        normalized
            .extensions
            .retain(|envelope| !ids.contains(&envelope.id));
        assert_eq!(
            normalized, expected.document,
            "unrelated claims cannot change decisions, proof authority, graph, or gaps"
        );
    }
}

#[test]
fn shared_preparation_keeps_the_exact_complete_work_boundary() {
    for mut fixture in fixtures() {
        let key =
            fixture.document.extensions.iter().any(|envelope| {
                envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE
            });
        let claims = unrelated_claims(&mut fixture);
        fixture.document.extensions.extend(claims);
        let cancellation = Cancellation::new();
        let required = ResolutionEngine::default()
            .estimate_work(&fixture.document, &cancellation)
            .unwrap()
            .required;
        assert!(required > 1);
        let exact = ResolutionEngine::new(
            ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, required).unwrap(),
        );
        let (complete, estimate) = exact
            .apply_document_bounded(fixture.document.clone(), context(), &cancellation)
            .unwrap();
        assert_eq!(estimate.required, required);
        assert!(estimate.fits());
        assert_authority(&complete, key);
        let short = ResolutionEngine::new(
            ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, required - 1).unwrap(),
        );
        let (_, estimate) = short
            .apply_document_bounded(fixture.document, context(), &cancellation)
            .unwrap();
        assert_eq!(estimate.required, required);
        assert!(
            !estimate.fits(),
            "one less unit must not report the whole pass complete"
        );
    }
}

#[test]
fn shared_preparation_does_not_coalesce_competing_compiler_proofs() {
    for mut fixture in fixtures() {
        let claims = unrelated_claims(&mut fixture);
        fixture.document.extensions.extend(claims);
        let key =
            fixture.document.extensions.iter().any(|envelope| {
                envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE
            });
        let position = fixture
            .document
            .extensions
            .iter()
            .position(|envelope| {
                envelope.namespace
                    == if key {
                        rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE
                    } else {
                        rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE
                    }
            })
            .unwrap();
        let old = fixture.document.extensions[position].clone();
        let competing = if key {
            let mut proof = rootlight_ir::decode_typescript_compiler_key_envelope(&old).unwrap();
            proof.profiles = vec!["competing-profile".to_owned()];
            rootlight_ir::new_typescript_compiler_key_envelope(
                old.repository,
                old.generation,
                old.provenance,
                old.evidence.source.clone().unwrap(),
                &proof,
            )
            .unwrap()
        } else {
            let mut proof = rootlight_ir::decode_typescript_compiler_jsx_envelope(&old).unwrap();
            proof.profiles[0].id = "competing-profile".to_owned();
            rootlight_ir::new_typescript_compiler_jsx_envelope(
                old.repository,
                old.generation,
                old.provenance,
                old.evidence.source.clone().unwrap(),
                &proof,
                &old.evidence.derivation,
            )
            .unwrap()
        };
        fixture.document.extensions.push(competing);
        fixture.validate();
        let mut without_claims = fixture.document.clone();
        without_claims
            .extensions
            .retain(|envelope| envelope.namespace != rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE);
        let expected = ResolutionEngine::default()
            .apply(without_claims, context(), &Cancellation::new())
            .unwrap();
        let output = ResolutionEngine::default()
            .apply(fixture.document, context(), &Cancellation::new())
            .unwrap();
        let rule = if key {
            ResolutionRule::TypeScriptCompilerKey
        } else {
            ResolutionRule::TypeScriptCompilerJsx
        };
        let refusals = output
            .batch
            .decisions
            .iter()
            .filter(|decision| decision.explanation.rule == rule)
            .collect::<Vec<_>>();
        assert_eq!(refusals.len(), usize::from(key));
        assert!(refusals.iter().all(|decision| {
            matches!(
                decision.outcome,
                ResolutionOutcome::Unresolved {
                    reason: UnresolvedReason::MissingDependency,
                    ..
                }
            ) && decision.explanation.candidates.is_empty()
        }));
        assert!(!output.document.provenance.iter().any(|record| {
            record.producer_kind == ProducerKind::Rule
                && record.rule.as_deref() == Some(if key { KEY_RULE } else { JSX_RULE })
        }));
        assert!(output.document.skipped_regions.iter().any(|gap| gap.detail
            == if key {
                "typescript-computed-key-identity-unavailable"
            } else {
                "jsx-runtime-and-component-binding-unavailable"
            }));
        assert_eq!(output.batch, expected.batch);
        let mut normalized = output.document;
        normalized
            .extensions
            .retain(|envelope| envelope.namespace != rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE);
        assert_eq!(normalized, expected.document);
    }
}

#[test]
fn unrelated_claims_do_not_make_malformed_capture_packets_authoritative() {
    for mut fixture in fixtures() {
        let claims = unrelated_claims(&mut fixture);
        fixture.document.extensions.extend(claims);
        let position = fixture
            .document
            .extensions
            .iter()
            .position(|envelope| {
                rootlight_ir::decode_typescript_program_capture_envelope(envelope)
                    .is_ok_and(|chunk| chunk.kind == TypeScriptProgramCaptureKind::Response)
            })
            .unwrap();
        let old = fixture.document.extensions[position].clone();
        let mut chunk = rootlight_ir::decode_typescript_program_capture_envelope(&old).unwrap();
        chunk.packet_hash = content_hash(b"a response packet that was never retained");
        let bad = rootlight_ir::new_typescript_program_capture_envelope(
            old.repository,
            old.generation,
            old.provenance,
            fixture
                .document
                .provenance
                .iter()
                .find(|record| record.id == old.provenance)
                .unwrap()
                .build_context
                .digest(),
            &chunk,
        )
        .unwrap();
        let original = fixture.document.extensions.clone();
        let mut module_remap = BTreeMap::new();
        for (index, envelope) in original.iter().enumerate() {
            let mut parents = envelope.evidence.derivation.clone();
            for parent in &mut parents {
                if *parent == FactRef::Fact(old.id) {
                    *parent = FactRef::Fact(bad.id);
                }
            }
            if envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE {
                let proof =
                    rootlight_ir::decode_typescript_compiler_module_envelope(envelope).unwrap();
                let replacement = rootlight_ir::new_typescript_compiler_module_envelope(
                    envelope.repository,
                    envelope.generation,
                    envelope.provenance,
                    envelope.evidence.source.clone().unwrap(),
                    &proof,
                    &parents,
                )
                .unwrap();
                module_remap.insert(envelope.id, replacement.id);
                fixture.document.extensions[index] = replacement;
            } else if envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE {
                let proof =
                    rootlight_ir::decode_typescript_compiler_jsx_envelope(envelope).unwrap();
                fixture.document.extensions[index] =
                    rootlight_ir::new_typescript_compiler_jsx_envelope(
                        envelope.repository,
                        envelope.generation,
                        envelope.provenance,
                        envelope.evidence.source.clone().unwrap(),
                        &proof,
                        &parents,
                    )
                    .unwrap();
            }
        }
        for (index, envelope) in original.iter().enumerate() {
            if envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE {
                let mut proof =
                    rootlight_ir::decode_typescript_compiler_key_envelope(envelope).unwrap();
                proof.module_proof = module_remap[&proof.module_proof];
                fixture.document.extensions[index] =
                    rootlight_ir::new_typescript_compiler_key_envelope(
                        envelope.repository,
                        envelope.generation,
                        envelope.provenance,
                        envelope.evidence.source.clone().unwrap(),
                        &proof,
                    )
                    .unwrap();
            }
        }
        fixture.document.extensions[position] = bad;
        fixture.validate();
        let mut without_claims = fixture.document.clone();
        without_claims
            .extensions
            .retain(|envelope| envelope.namespace != rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE);
        let expected = ResolutionEngine::default()
            .apply(without_claims, context(), &Cancellation::new())
            .unwrap();
        let output = ResolutionEngine::default()
            .apply(fixture.document, context(), &Cancellation::new())
            .unwrap();
        for decision in &output.batch.decisions {
            if matches!(
                decision.explanation.rule,
                ResolutionRule::TypeScriptCompilerModule
                    | ResolutionRule::TypeScriptCompilerKey
                    | ResolutionRule::TypeScriptCompilerJsx
            ) {
                assert!(matches!(
                    decision.outcome,
                    ResolutionOutcome::Unresolved {
                        reason: UnresolvedReason::MissingDependency,
                        ..
                    }
                ));
                assert!(decision.explanation.candidates.is_empty());
            }
        }
        assert!(!output.document.provenance.iter().any(|record| {
            record.producer_kind == ProducerKind::Rule
                && matches!(
                    record.rule.as_deref(),
                    Some(MODULE_RULE | KEY_RULE | JSX_RULE)
                )
        }));
        assert_eq!(
            output.document.skipped_regions,
            expected.document.skipped_regions
        );
        let key =
            output.document.extensions.iter().any(|envelope| {
                envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE
            });
        if key {
            assert!(
                output
                    .document
                    .skipped_regions
                    .iter()
                    .any(|gap| { gap.detail == "typescript-computed-key-identity-unavailable" })
            );
            assert!(output.document.skipped_regions.iter().any(|gap| {
                matches!(
                    gap.detail.as_str(),
                    "typescript-module-import-build-context-unverified"
                        | "unresolved-import-target"
                )
            }));
        } else {
            assert!(
                output
                    .document
                    .skipped_regions
                    .iter()
                    .any(|gap| { gap.detail == "jsx-runtime-and-component-binding-unavailable" })
            );
            assert!(
                !output
                    .document
                    .occurrences
                    .iter()
                    .any(|site| { site.syntax_kind == "typescript.jsx_compiler_tag.reference" })
            );
        }
        assert_eq!(output.batch, expected.batch);
        let mut normalized = output.document;
        normalized
            .extensions
            .retain(|envelope| envelope.namespace != rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE);
        assert_eq!(normalized, expected.document);
    }
}
