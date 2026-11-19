//! Shared native-map preparation is scoped to one immutable pre-application frame.
//! Both proof families retain independent refusal and cancellation checks.

use super::*;
use rootlight_ids::{GenerationId, RepositoryId, content_hash};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, ExtensionCriticality, FactEvidence, FactRef,
    NormalizedIrDocument, ProducerIdentity, SourceRef, TypeScriptProgramCaptureChunk,
    TypeScriptProgramCaptureKind,
};

fn frame() -> NormalizedIrDocument {
    let repository = RepositoryId::from_bytes([1; 16]);
    let generation = GenerationId::from_bytes([2; 20]);
    let file = FileId::from_bytes([3; 20]);
    let context = content_hash(b"shared-frame");
    let source = SourceRef::new(
        repository,
        generation,
        SourceSpan::new(file, 0, 1).unwrap(),
        content_hash(b"x"),
        None,
    );
    let mut document = NormalizedIrDocument::empty(repository, generation);
    let mut compiler = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository,
        generation,
        producer_kind: ProducerKind::Compiler,
        producer: ProducerIdentity::new("rootlight-typescript-program", "1", context).unwrap(),
        binary_digest: content_hash(b"compiler"),
        frontend_version: Some("4.9.5".to_owned()),
        language: "typescript".to_owned(),
        tier: AnalysisTier::TierB,
        build_context: BuildContextIdentity::new(context),
        input_sources: vec![source.clone()],
        evidence_sources: Vec::new(),
        derivation_parents: Vec::new(),
        rule: Some("typescript.compiler-program-capture/1".to_owned()),
    };
    compiler.id = rootlight_ir::derive_provenance_record_id(&compiler).unwrap();
    document.files.push(FileRecord {
        id: file,
        repository,
        generation,
        path: "source.ts".to_owned(),
        language: "typescript".to_owned(),
        encoding: "utf-8".to_owned(),
        generated: false,
        content_hash: source.content_hash(),
        byte_length: 1,
        provenance: compiler.id,
        evidence: FactEvidence {
            source: Some(source),
            derivation: Vec::new(),
        },
        path_locator: None,
    });
    for (kind, text) in [
        (TypeScriptProgramCaptureKind::Request, "{}"),
        (TypeScriptProgramCaptureKind::Response, "{} "),
    ] {
        document.extensions.push(
            rootlight_ir::new_typescript_program_capture_envelope(
                repository,
                generation,
                compiler.id,
                context,
                &TypeScriptProgramCaptureChunk {
                    kind,
                    provider: context,
                    packet_hash: content_hash(text.as_bytes()),
                    packet_bytes: text.len(),
                    index: 0,
                    text: text.to_owned(),
                },
            )
            .unwrap(),
        );
    }
    for (id, namespace) in [
        (10, rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE),
        (11, rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE),
        (12, rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE),
    ] {
        document.extensions.push(ExtensionEnvelope {
            id: FactId::from_bytes([id; 20]),
            repository,
            generation,
            namespace: namespace.to_owned(),
            version: "1".to_owned(),
            criticality: ExtensionCriticality::Noncritical,
            payload: "{}".to_owned(),
            provenance: compiler.id,
            evidence: FactEvidence {
                source: None,
                derivation: vec![FactRef::Fact(compiler.id)],
            },
        });
    }
    document.provenance.push(compiler);
    document
}

#[test]
fn observation_budget_counts_the_shared_frame_once_and_preserves_family_priority() {
    for (limit, admitted, consumed, pending) in [
        (126, [true, true], 126, 0),
        (117, [true, false], 117, 9),
        (109, [false, true], 109, 17),
        (108, [false, false], 0, 126),
    ] {
        let mut budget = ResolutionWorkBudget::new(limit);
        let estimates = [
            umd::ObservationWork {
                common: 100,
                rows: 17,
            },
            umd::ObservationWork {
                common: 100,
                rows: 9,
            },
        ];
        assert_eq!(
            reserve_observations(estimates, &mut budget, true).unwrap(),
            (admitted, pending)
        );
        assert_eq!(budget.consumed(), consumed);
    }
}

#[test]
fn jsx_library_and_local_selection_build_one_frame_and_authenticate_one_capture() {
    let document = frame();
    let cancellation = Cancellation::new();
    let preparation =
        Preparation::build(&document.extensions, &document.occurrences, &cancellation).unwrap();
    let separate = jsx::required_work(&document, &preparation.extensions).unwrap()
        + library_keys::required_work(&document, &preparation.extensions).unwrap()
        + local_keys::required_work(&document, &preparation.extensions).unwrap();
    assert_eq!(
        selected_work(&document, &preparation.extensions, BindingSites::default()).unwrap(),
        separate
            - 2 * (document.files.len()
                + document.provenance.len()
                + preparation.extensions.shared_capture_work())
            - document.relations.len()
    );
    assert_eq!(
        selected_work(
            &document,
            &preparation.extensions,
            BindingSites {
                umd: true,
                export_equals: true
            }
        )
        .unwrap(),
        selected_work(&document, &preparation.extensions, BindingSites::default()).unwrap()
    );
    let before = SELECTION_FRAME_BUILDS.with(std::cell::Cell::get);
    let selected = select_shared(
        &document,
        &preparation,
        &mut ResolutionWorkBudget::new(crate::MAX_RESOLUTION_WORK_LIMIT),
        false,
        BindingSites {
            umd: true,
            export_equals: true,
        },
        &cancellation,
    )
    .unwrap();
    assert!(
        selected.library.is_empty() && selected.local.is_empty() && selected.jsx.is_empty(),
        "malformed captures remain unqualified for every consumer"
    );
    assert_eq!(
        SELECTION_FRAME_BUILDS.with(std::cell::Cell::get),
        before + 1
    );
    assert_eq!(preparation.extensions.capture_checks(), 1);
    let standalone = SELECTION_FRAME_BUILDS.with(std::cell::Cell::get);
    library_keys::select(&document, &preparation, &cancellation).unwrap();
    jsx::select(&document, &preparation, &cancellation).unwrap();
    local_keys::select(&document, &preparation, &cancellation).unwrap();
    assert_eq!(
        SELECTION_FRAME_BUILDS.with(std::cell::Cell::get),
        standalone + 3
    );
    assert_eq!(preparation.extensions.capture_checks(), 4);
}

#[test]
fn a_shared_frame_refuses_different_source_allocations_and_cancelled_selection() {
    let document = frame();
    let frame = SelectionFrame::build(&document, &Cancellation::new()).unwrap();
    assert!(frame.check(&document).is_ok());
    assert!(matches!(
        frame.check(&document.clone()),
        Err(ResolutionError::UnsupportedIdentityRemap)
    ));
    let preparation = Preparation::build(
        &document.extensions,
        &document.occurrences,
        &Cancellation::new(),
    )
    .unwrap();
    let cancellation = Cancellation::new();
    cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(matches!(
        select_shared(
            &document,
            &preparation,
            &mut ResolutionWorkBudget::new(crate::MAX_RESOLUTION_WORK_LIMIT),
            false,
            BindingSites::default(),
            &cancellation
        ),
        Err(ResolutionError::Cancelled(_))
    ));
}

#[test]
fn missing_capture_does_not_hide_a_foreign_occurrence_frame() {
    let mut document = frame();
    document.extensions.retain(|envelope| {
        envelope.namespace != rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE
    });
    let foreign = Vec::<rootlight_ir::OccurrenceRecord>::with_capacity(1);
    let cancellation = Cancellation::new();
    let preparation = Preparation::build(&document.extensions, &foreign, &cancellation).unwrap();
    assert!(matches!(
        select_shared(
            &document,
            &preparation,
            &mut ResolutionWorkBudget::new(crate::MAX_RESOLUTION_WORK_LIMIT),
            false,
            BindingSites::default(),
            &cancellation
        ),
        Err(ResolutionError::UnsupportedIdentityRemap)
    ));
    assert!(matches!(
        jsx::select(&document, &preparation, &cancellation),
        Err(ResolutionError::UnsupportedIdentityRemap)
    ));
    assert!(matches!(
        library_keys::select(&document, &preparation, &cancellation),
        Err(ResolutionError::UnsupportedIdentityRemap)
    ));
    assert!(matches!(
        local_keys::select(&document, &preparation, &cancellation),
        Err(ResolutionError::UnsupportedIdentityRemap)
    ));
}
