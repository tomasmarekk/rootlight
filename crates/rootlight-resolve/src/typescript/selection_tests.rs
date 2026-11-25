//! Shared native-map preparation is scoped to one immutable pre-application frame.
//! Binding families retain independent refusal and cancellation checks.

use super::*;
use rootlight_ids::{GenerationId, RepositoryId, content_hash};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, Confidence, EvidenceKind, ExtensionCriticality,
    FactEvidence, FactRef, NormalizedIrDocument, OccurrenceTarget, ProducerIdentity, SourceRef,
    TypeScriptProgramCaptureChunk, TypeScriptProgramCaptureKind,
};

fn frame() -> NormalizedIrDocument {
    captured_frame(b"x", "{}", "{} ")
}

#[test]
fn project_import_census_retains_conflicts_and_ignores_foreign_edges() {
    let mut document = frame();
    let mut provenance = document.provenance[0].clone();
    provenance.producer_kind = ProducerKind::Derivation;
    provenance.id = rootlight_ir::derive_provenance_record_id(&provenance).unwrap();
    let file = &mut document.files[0];
    file.provenance = provenance.id;
    let files = BTreeMap::from([(file.id, &*file)]);
    let producers = BTreeMap::from([(provenance.id, &provenance)]);
    let source = file.evidence.source.as_ref().unwrap();
    let targets = [
        SymbolId::from_bytes([30; 20]),
        SymbolId::from_bytes([31; 20]),
    ];
    let mut edge = RelationRecord {
        id: FactId::from_bytes([0; 20]),
        repository: file.repository,
        generation: file.generation,
        subject: RelationEndpoint::File(file.id),
        predicate: RelationPredicate::Imports,
        object: RelationEndpoint::Entity(targets[0]),
        confidence: Confidence::new(900).unwrap(),
        evidence_kind: EvidenceKind::Syntax,
        provenance: provenance.id,
        evidence: file.evidence.clone(),
    };
    let mut census = ProjectImports::new();
    index_project_import(&edge, &files, &producers, &mut census);
    index_project_import(&edge, &files, &producers, &mut census);
    edge.object = RelationEndpoint::Entity(targets[1]);
    index_project_import(&edge, &files, &producers, &mut census);
    edge.object = RelationEndpoint::Entity(SymbolId::from_bytes([32; 20]));
    edge.provenance = document.provenance[0].id;
    index_project_import(&edge, &files, &producers, &mut census);
    assert_eq!(
        census,
        BTreeMap::from([(source.span(), BTreeSet::from(targets))])
    );
}

fn captured_frame(text: &[u8], request: &str, response: &str) -> NormalizedIrDocument {
    let repository = RepositoryId::from_bytes([1; 16]);
    let generation = GenerationId::from_bytes([2; 20]);
    let file = FileId::from_bytes([3; 20]);
    let context = content_hash(b"shared-frame");
    let byte_length = u64::try_from(text.len()).unwrap();
    let source = SourceRef::new(
        repository,
        generation,
        SourceSpan::new(file, 0, byte_length).unwrap(),
        content_hash(text),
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
        byte_length,
        provenance: compiler.id,
        evidence: FactEvidence {
            source: Some(source),
            derivation: Vec::new(),
        },
        path_locator: None,
    });
    for (kind, text) in [
        (TypeScriptProgramCaptureKind::Request, request),
        (TypeScriptProgramCaptureKind::Response, response),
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
        (126, [true, true, false], 126, 0),
        (117, [true, false, false], 117, 9),
        (109, [false, true, false], 109, 17),
        (108, [false, false, false], 0, 126),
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
            umd::ObservationWork::default(),
        ];
        assert_eq!(
            ObservationWork {
                programs: 0,
                property: None,
                bindings: [
                    estimates[0],
                    estimates[1],
                    estimates[2],
                    umd::ObservationWork::default()
                ],
            }
            .reserve(&mut budget, true)
            .unwrap(),
            (
                false,
                [admitted[0], admitted[1], admitted[2], false],
                pending
            )
        );
        assert_eq!(budget.consumed(), consumed);
    }
}

#[test]
fn constructor_rows_share_common_work_after_umd_and_export_equals() {
    let estimates = [17, 9, 6].map(|rows| umd::ObservationWork { common: 100, rows });
    for (limit, admitted, consumed, pending) in [
        (132, [true, true, true], 132, 0),
        (131, [true, true, false], 126, 6),
        (117, [true, false, false], 117, 15),
        (115, [false, true, true], 115, 17),
        (106, [false, false, true], 106, 26),
        (105, [false, false, false], 0, 132),
    ] {
        let mut budget = ResolutionWorkBudget::new(limit);
        assert_eq!(
            ObservationWork {
                programs: 0,
                property: None,
                bindings: [
                    estimates[0],
                    estimates[1],
                    estimates[2],
                    umd::ObservationWork::default()
                ],
            }
            .reserve(&mut budget, true)
            .unwrap(),
            (
                false,
                [admitted[0], admitted[1], admitted[2], false],
                pending
            )
        );
        assert_eq!(budget.consumed(), consumed);
    }
}

#[test]
fn property_and_umd_reserve_one_program_trace_with_independent_family_admission() {
    let estimates = ObservationWork {
        programs: 100,
        property: Some(17),
        bindings: [
            umd::ObservationWork {
                common: 102,
                rows: 9,
            },
            umd::ObservationWork::default(),
            umd::ObservationWork::default(),
            umd::ObservationWork::default(),
        ],
    };
    assert_eq!(estimates.required().unwrap(), 128);
    for (limit, property, umd, consumed, pending) in [
        (128, true, true, 128, 0),
        (127, true, false, 117, 11),
        (116, false, true, 111, 17),
        (110, false, false, 0, 128),
    ] {
        let mut budget = ResolutionWorkBudget::new(limit);
        assert_eq!(
            estimates.reserve(&mut budget, true).unwrap(),
            (property, [umd, false, false, false], pending)
        );
        assert_eq!(budget.consumed(), consumed);
    }
    let mut budget = ResolutionWorkBudget::new(127);
    assert!(matches!(
        estimates.reserve(&mut budget, false),
        Err(ResolutionError::WorkLimit { .. })
    ));
    assert_eq!(budget.consumed(), 117);
}

#[test]
fn package_and_umd_share_censuses_and_preserve_pending_work_at_the_limit() {
    const PACKET: &str = r#"{
        "programs": [{
            "lookup_start": 0,
            "lookup_end": 0,
            "source_files": [{"path": "/__rootlight_project__/source.ts", "origin": "project"}],
            "umd_type_bindings": [{
                "source": "/__rootlight_project__/source.ts",
                "qualified": {"start": 8, "end": 15},
                "qualifier": {"start": 8, "end": 10},
                "member": {"start": 11, "end": 15},
                "name": "Type",
                "target": {
                    "path": "/__rootlight_project__/provider.d.ts",
                    "declaration": {"start": 15, "end": 32},
                    "name": {"start": 20, "end": 24}
                },
                "namespace": {"declaration": {"start": 0, "end": 34}, "name": {"start": 10, "end": 12}},
                "export_assignment": {"declaration": {"start": 35, "end": 47}, "name": {"start": 44, "end": 46}},
                "global_alias": {"declaration": {"start": 48, "end": 71}, "name": {"start": 68, "end": 70}}
            }],
            "package_global_calls": [{
                "source": "/__rootlight_project__/source.ts",
                "call": {"start": 0, "end": 6},
                "callee": {"start": 0, "end": 4},
                "name": "test",
                "target": {
                    "path": "/__rootlight_project__/node_modules/runner/globals.d.ts",
                    "declaration": {"start": 14, "end": 32},
                    "name": {"start": 14, "end": 18}
                }
            }]
        }],
        "lookups": []
    }"#;
    let mut document = captured_frame(b"test(); NS.Type", r#"{"libraries":[]}"#, PACKET);
    let file = &document.files[0];
    for (role, syntax, text, start, end) in [
        (
            OccurrenceRole::CallSite,
            "typescript.call.call",
            "test",
            0,
            4,
        ),
        (
            OccurrenceRole::Reference,
            package_globals::REFERENCE,
            "test",
            0,
            4,
        ),
        (OccurrenceRole::TypeUse, umd::USE, "Type", 11, 15),
    ] {
        let source = SourceRef::new(
            file.repository,
            file.generation,
            SourceSpan::new(file.id, start, end).unwrap(),
            file.content_hash,
            None,
        );
        let text_hash = content_hash(text.as_bytes());
        let mut occurrence = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: file.repository,
            generation: file.generation,
            file: file.id,
            source: source.clone(),
            role,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash },
            syntactic_text_hash: text_hash,
            syntax_kind: syntax.to_owned(),
            provenance: file.provenance,
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        occurrence.id = rootlight_ir::derive_occurrence_record_id(&occurrence).unwrap();
        document.occurrences.push(occurrence);
    }
    let mut relation = RelationRecord {
        id: FactId::from_bytes([0; 20]),
        repository: file.repository,
        generation: file.generation,
        subject: RelationEndpoint::Repository(file.repository),
        predicate: RelationPredicate::Contains,
        object: RelationEndpoint::File(file.id),
        confidence: Confidence::new(900).unwrap(),
        evidence_kind: EvidenceKind::Syntax,
        provenance: file.provenance,
        evidence: file.evidence.clone(),
    };
    relation.id = rootlight_ir::derive_relation_record_id(&relation).unwrap();
    document.relations.push(relation);

    let cancellation = Cancellation::new();
    let preparation =
        Preparation::build(&document.extensions, &document.occurrences, &cancellation).unwrap();
    let frame = SelectionFrame::build(&document, &cancellation).unwrap();
    let capture = preparation
        .extensions
        .capture(
            &frame.files,
            &frame.provenance,
            &document.extensions,
            &cancellation,
        )
        .unwrap()
        .unwrap();
    let json = capture.json(&cancellation).unwrap().unwrap();
    let mut sites = BindingSites::default();
    for occurrence in &document.occurrences {
        sites.observe(occurrence);
    }
    assert!(sites.umd && sites.package_global_call);
    assert!(preparation.occurrences.is_some());

    let estimate = |sites, has_occurrences| {
        ObservationWork::new(&document, capture, json, sites, false, has_occurrences)
    };
    let legacy_only = BindingSites {
        package_global_call: false,
        ..sites
    };
    let package_only = BindingSites {
        umd: false,
        ..sites
    };
    for (sites, admitted, with_census, standalone) in [
        (legacy_only, [true, false, false, false], 40, 43),
        (package_only, [false, false, false, true], 10, 13),
    ] {
        assert_eq!(estimate(sites, true).required().unwrap(), with_census);
        let standalone_work = estimate(sites, false);
        assert_eq!(standalone_work.required().unwrap(), standalone);
        for (limit, admitted, pending) in [
            (standalone, admitted, 0),
            (standalone - 1, [false; 4], standalone),
        ] {
            let mut budget = ResolutionWorkBudget::new(limit);
            assert_eq!(
                standalone_work.reserve(&mut budget, true).unwrap(),
                (false, admitted, pending)
            );
            assert_eq!(budget.consumed(), standalone - pending);
        }
    }

    // Both families reuse the relation scan, and the prebuilt occurrence census
    // saves three more visits without changing either family's row charge.
    let combined = estimate(sites, true);
    assert_eq!(combined.required().unwrap(), 48);
    assert_eq!(estimate(sites, false).required().unwrap(), 51);
    for (limit, admitted, consumed, pending) in [
        (48, [true, false, false, true], 48, 0),
        (47, [true, false, false, false], 40, 8),
        (17, [false, false, false, true], 17, 31),
        (16, [false, false, false, false], 0, 48),
    ] {
        let mut budget = ResolutionWorkBudget::new(limit);
        assert_eq!(
            combined.reserve(&mut budget, true).unwrap(),
            (false, admitted, pending)
        );
        assert_eq!(budget.consumed(), consumed);
    }
}

#[test]
fn constructor_rows_pay_one_skipped_region_pass_and_legacy_rows_pay_none() {
    let document = frame();
    let cancellation = Cancellation::new();
    let preparation =
        Preparation::build(&document.extensions, &document.occurrences, &cancellation).unwrap();
    let frame = SelectionFrame::build(&document, &cancellation).unwrap();
    let capture = preparation
        .extensions
        .capture(
            &frame.files,
            &frame.provenance,
            &document.extensions,
            &cancellation,
        )
        .unwrap()
        .unwrap();
    const PACKET: &[u8] = br#"{
        "programs": [{
            "lookup_start": 0,
            "lookup_end": 0,
            "source_files": [],
            "umd_constructor_alias_bindings": [{
                "source": "/__rootlight_project__/caller.ts",
                "construction": {"start": 0, "end": 11},
                "callee": {"start": 4, "end": 9},
                "name": "Alias",
                "target": {
                    "path": "/__rootlight_project__/provider.d.ts",
                    "declaration": {"start": 0, "end": 25},
                    "name": {"start": 20, "end": 25}
                }
            }]
        }],
        "lookups": []
    }"#;
    let mut json = compiler::CaptureJson::parse(br#"{"libraries":[]}"#, PACKET, &cancellation)
        .unwrap()
        .unwrap();
    let initial = umd_constructor_alias::selection_work(&document, capture, &json).unwrap();
    assert!(initial.common > 0 && initial.rows > 0);
    let mut with_gap = document.clone();
    let file = &document.files[0];
    let source = file.evidence.source.clone().unwrap();
    with_gap.skipped_regions.push(rootlight_ir::SkippedRegion {
        id: FactId::from_bytes([20; 20]),
        repository: file.repository,
        generation: file.generation,
        source: source.clone(),
        domain: rootlight_ir::FactDomain::Relations,
        reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
        detail: "ecmascript-constructor-binding-and-dispatch-unavailable".to_owned(),
        provenance: file.provenance,
        evidence: FactEvidence {
            source: Some(source),
            derivation: Vec::new(),
        },
    });
    let observed = umd_constructor_alias::selection_work(&with_gap, capture, &json).unwrap();
    assert_eq!(observed.common, initial.common);
    assert_eq!(observed.rows, initial.rows + 1);
    json.response["programs"][0]
        .as_object_mut()
        .unwrap()
        .remove("umd_constructor_alias_bindings");
    let legacy = umd_constructor_alias::selection_work(&with_gap, capture, &json).unwrap();
    assert_eq!((legacy.common, legacy.rows), (0, 0));
}

#[test]
fn constructor_alias_does_not_activate_an_older_binding_frame() {
    let legacy = BindingSites {
        constructor_call: true,
        umd_export: true,
        ..BindingSites::default()
    };
    assert!(!legacy.active());
    assert!(!legacy.constructor_alias());
    assert!(
        BindingSites {
            export_equals: true,
            ..legacy
        }
        .constructor_alias()
    );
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
                export_equals: true,
                constructor_call: true,
                umd_export: true,
                package_global_call: false,
                aliased_import: false,
                ..BindingSites::default()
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
            constructor_call: true,
            umd_export: true,
            package_global_call: false,
            aliased_import: false,
            ..BindingSites::default()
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

fn alias_reuse_fixture(include_rows: bool) -> NormalizedIrDocument {
    let file_id = FileId::from_bytes([3; 20]);
    let text = "{}";
    let hash = content_hash(text.as_bytes()).to_string();
    let compiler = content_hash(b"compiler")
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let virtual_path = "/__rootlight_project__/source.ts";
    let request = serde_json::json!({
        "schema": "rootlight.typescript_program_request/1",
        "request_id": "alias-reuse",
        "compiler": {"version": "4.9.5", "bundle_digest": compiler},
        "sources": [{"path": "source.ts", "file_id": file_id.to_string(), "content_hash": hash, "text": text}],
        "profiles": [{"id": "root", "config_path": "source.ts"}],
        "libraries": []
    });
    let lookup = serde_json::json!({"path": virtual_path, "operation": "read_file", "outcome": "present", "content_hash": hash});
    let mut response = serde_json::json!({
        "schema": "rootlight.typescript_program_result/1",
        "request_id": "alias-reuse",
        "scope": "compiler_program_only",
        "compiler_version": "4.9.5",
        "bundle_digest": compiler,
        "lookups": vec![lookup; 64],
        "programs": [{
            "id": "root", "config_path": "source.ts", "effective_options": {},
            "lookup_start": 0, "lookup_end": 64, "configuration_lookup_end": 1,
            "configuration_diagnostics": [], "imports": [],
            "source_files": [{"path": virtual_path, "origin": "project", "file_id": file_id.to_string(), "content_hash": hash}]
        }]
    });
    if include_rows {
        // A shaped but inapplicable row reaches the compiler handoff without
        // depending on application graph custody or a native alias outcome.
        response["programs"][0]["aliased_import_bindings"] = serde_json::json!([
            {"importer": virtual_path, "statement": {"start": 0, "end": 1},
             "declarations": [{"path": virtual_path, "declaration": {"start": 0, "end": 1}}]}
        ]);
    }
    captured_frame(text.as_bytes(), &request.to_string(), &response.to_string())
}

fn retain_fixture_aliases(document: &NormalizedIrDocument, cancel: &Cancellation) -> Preparation {
    let prepared = Preparation::build(&document.extensions, &document.occurrences, cancel).unwrap();
    let frame = SelectionFrame::build(document, cancel).unwrap();
    let capture = prepared
        .extensions
        .capture(
            &frame.files,
            &frame.provenance,
            &document.extensions,
            cancel,
        )
        .unwrap()
        .unwrap();
    let sites = BindingSites {
        aliased_import: true,
        ..BindingSites::default()
    };
    select_observations(
        document,
        &frame,
        capture,
        (&prepared, true, None),
        sites.without_aliased_imports(),
        (
            &mut ResolutionWorkBudget::new(crate::MAX_RESOLUTION_WORK_LIMIT),
            false,
        ),
        cancel,
    )
    .unwrap();
    assert!(capture.alias_admission().is_some());
    prepared
}

#[test]
fn alias_work_includes_utf16_source_projection() {
    let cancel = Cancellation::new();
    let original = alias_reuse_fixture(true);
    let preparation =
        Preparation::build(&original.extensions, &original.occurrences, &cancel).unwrap();
    let frame = SelectionFrame::build(&original, &cancel).unwrap();
    let capture = preparation
        .extensions
        .capture(
            &frame.files,
            &frame.provenance,
            &original.extensions,
            &cancel,
        )
        .unwrap()
        .unwrap();
    let json = capture.json(&cancel).unwrap().unwrap();
    let estimate = |document: &NormalizedIrDocument| {
        aliased_imports::row_work_with_shared(document, json, Default::default()).unwrap()
    };
    let mut utf16 = original.clone();
    utf16.files[0].encoding = "utf-16le".to_owned();
    assert_eq!(estimate(&utf16) - estimate(&original), 38);
}

#[test]
fn alias_compiler_reuse_conserves_program_work_after_claim_append() {
    let cancel = Cancellation::new();
    let sites = BindingSites {
        aliased_import: true,
        ..BindingSites::default()
    };
    let mut document = alias_reuse_fixture(true);
    let retained = retain_fixture_aliases(&document, &cancel);
    let mut claim = rootlight_ir::SymbolIdentityClaim {
        symbol: SymbolId::from_bytes([0; 20]),
        repository: document.repository,
        language: "typescript".to_owned(),
        kind: EntityKind::ExternalSymbol,
        container: None,
        container_identity: Vec::new(),
        declared_identity: "packageGlobal".to_owned(),
        signature_discriminator: vec![1],
        build_context_discriminator: vec![2],
    };
    claim.symbol = claim.derived_symbol();
    let anchor = document.files[0].evidence.source.clone().unwrap();
    document.extensions.push(
        rootlight_ir::new_symbol_identity_claim_envelope(
            &claim,
            document.generation,
            document.provenance[0].id,
            anchor,
        )
        .unwrap(),
    );
    let standalone =
        Preparation::build(&document.extensions, &document.occurrences, &cancel).unwrap();
    let measure = |preparation, census| {
        let mut work = ResolutionWorkBudget::new(crate::MAX_RESOLUTION_WORK_LIMIT);
        let result = select_aliased_imports_late(
            &document,
            &mut work,
            (sites, preparation),
            (None, census, None),
            &cancel,
        )
        .unwrap();
        assert!(result.proofs.is_empty());
        work.consumed()
    };
    let reuse = measure(&retained, None);
    let fresh = measure(&standalone, None);
    assert_eq!(fresh - reuse, 66);
    let census = |extensions: &[rootlight_ir::ExtensionEnvelope]| {
        let mut census = CaptureCensus::new(extensions);
        extensions.iter().for_each(|row| census.observe(row));
        census
    };
    let current = census(&document.extensions);
    let foreign = census(&document.extensions.clone());
    assert_eq!(measure(&retained, Some(&current)), reuse - 4);
    assert_eq!(measure(&retained, Some(&foreign)), reuse);
    assert_eq!(measure(&standalone, Some(&current)), fresh);
    println!(
        "alias compiler work with committed claim shape: {fresh} standalone, {reuse} retained"
    );
    let mut bounded = ResolutionWorkBudget::new(reuse - 1);
    assert!(matches!(
        select_aliased_imports_late(
            &document,
            &mut bounded,
            (sites, &retained),
            (None, None, None),
            &cancel,
        ),
        Err(ResolutionError::WorkLimit { .. })
    ));
    let result = select_aliased_imports_late(
        &document,
        &mut ResolutionWorkBudget::new(reuse - 1),
        (sites, &retained),
        (None, Some(&current), None),
        &cancel,
    )
    .unwrap();
    assert!(result.proofs.is_empty());
}

#[test]
fn alias_compiler_reuse_rejects_foreign_source_producer_and_chunk_custody() {
    let cancel = Cancellation::new();
    let original = alias_reuse_fixture(true);
    let retained = retain_fixture_aliases(&original, &cancel);
    let sites = BindingSites {
        aliased_import: true,
        ..BindingSites::default()
    };
    let mutators: [fn(&mut NormalizedIrDocument); 5] = [
        |doc| doc.files[0].content_hash = content_hash(b"edited bytes"),
        |doc| doc.generation = GenerationId::from_bytes([8; 20]),
        |doc| doc.provenance[0].binary_digest = content_hash(b"different compiler"),
        |doc| doc.extensions[0].payload.push(' '),
        |doc| doc.extensions.push(doc.extensions[0].clone()),
    ];
    for mutate in mutators {
        let mut changed = original.clone();
        mutate(&mut changed);
        let mut census =
            CaptureCensus::new(&changed.extensions).with_provenance(&changed.provenance);
        changed
            .extensions
            .iter()
            .for_each(|row| census.observe(row));
        for (ordinal, row) in changed.provenance.iter().enumerate() {
            census.observe_producer(ordinal, row);
        }
        for census in [None, Some(&census)] {
            let mut work = ResolutionWorkBudget::new(crate::MAX_RESOLUTION_WORK_LIMIT);
            assert!(matches!(
                select_aliased_imports_late(
                    &changed,
                    &mut work,
                    (sites, &retained),
                    (None, census, None),
                    &cancel,
                ),
                Err(ResolutionError::UnsupportedIdentityRemap)
            ));
        }
    }
}

#[test]
fn alias_compiler_reuse_visits_only_current_producers() {
    let cancel = Cancellation::new();
    let mut document = alias_reuse_fixture(true);
    let retained = retain_fixture_aliases(&document, &cancel);
    let sites = BindingSites {
        aliased_import: true,
        ..BindingSites::default()
    };
    let mut unrelated = document.provenance[0].clone();
    unrelated.producer =
        ProducerIdentity::new("unrelated", "1", content_hash(b"unrelated")).unwrap();
    unrelated.rule = None;
    for value in 0..32 {
        unrelated.id = FactId::from_bytes([100 + value; 20]);
        document.provenance.push(unrelated.clone());
    }
    let census = |document: &NormalizedIrDocument| {
        let mut census =
            CaptureCensus::new(&document.extensions).with_provenance(&document.provenance);
        for row in &document.extensions {
            census.observe(row);
        }
        for (ordinal, row) in document.provenance.iter().enumerate() {
            census.observe_producer(ordinal, row);
        }
        census
    };
    let select = |document: &NormalizedIrDocument, census, work: &mut ResolutionWorkBudget| {
        select_aliased_imports_late(
            document,
            work,
            (sites, &retained),
            (None, census, None),
            &cancel,
        )
    };
    let current = census(&document);
    let mut full = ResolutionWorkBudget::new(crate::MAX_RESOLUTION_WORK_LIMIT);
    let mut sparse = ResolutionWorkBudget::new(crate::MAX_RESOLUTION_WORK_LIMIT);
    let expected = select(&document, None, &mut full).unwrap();
    let actual = select(&document, Some(&current), &mut sparse).unwrap();
    assert_eq!(expected.has_direct_rows, actual.has_direct_rows);
    assert_eq!(expected.proofs.len(), actual.proofs.len());
    assert!(full.consumed() - sparse.consumed() > 60);

    // A conflicting compiler-shaped record must remain visible to validation.
    unrelated.id = FactId::from_bytes([132; 20]);
    unrelated.rule = document.provenance[0].rule.clone();
    document.provenance.push(unrelated);
    let current = census(&document);
    assert!(matches!(
        select(&document, Some(&current), &mut sparse),
        Err(ResolutionError::UnsupportedIdentityRemap)
    ));
}

#[test]
fn alias_compiler_reuse_keeps_an_absent_section_free() {
    let cancel = Cancellation::new();
    let document = alias_reuse_fixture(false);
    let retained = retain_fixture_aliases(&document, &cancel);
    let sites = BindingSites {
        aliased_import: true,
        ..BindingSites::default()
    };
    let mut work = ResolutionWorkBudget::new(0);
    let result = select_aliased_imports_late(
        &document,
        &mut work,
        (sites, &retained),
        (None, None, None),
        &cancel,
    )
    .unwrap();
    assert!(result.proofs.is_empty());
    assert_eq!(work.consumed(), 0);
}

#[test]
fn alias_reuses_final_entity_ordinals_and_charges_a_foreign_frame() {
    let cancellation = Cancellation::new();
    let mut document = alias_reuse_fixture(true);
    let entity = |byte| EntityRecord {
        id: SymbolId::from_bytes([byte; 20]),
        repository: document.repository,
        generation: document.generation,
        kind: EntityKind::ExternalSymbol,
        language: "typescript".to_owned(),
        tier: AnalysisTier::TierB,
        canonical_name: format!("external{byte}"),
        display_name: format!("external{byte}"),
        qualified_name: format!("external{byte}"),
        container: None,
        visibility: rootlight_ir::EntityVisibility::Unknown,
        flags: Vec::new(),
        provenance: document.provenance[0].id,
        evidence: FactEvidence {
            source: None,
            derivation: Vec::new(),
        },
    };
    document.entities.push(entity(8));
    let mut slots = EntitySlots::new(&document.entities, &cancellation).unwrap();
    let appended = entity(9);
    slots.record(appended.id, document.entities.len());
    document.entities.push(appended);
    let slots = slots.seal(&document.entities);
    let frame = SelectionFrame::build_frame(&document, false, Some(&slots), &cancellation).unwrap();
    for row in &document.entities {
        assert_eq!(frame.entity(row.id), Some(row));
    }
    assert!(frame.entity(SymbolId::from_bytes([10; 20])).is_none());

    let sites = BindingSites {
        aliased_import: true,
        ..BindingSites::default()
    };
    let retained = retain_fixture_aliases(&document, &cancellation);
    let consumed = |document: &NormalizedIrDocument, limit, slots: Option<&EntitySlots>| {
        let mut work = ResolutionWorkBudget::new(limit);
        let selection = select_aliased_imports_late(
            document,
            &mut work,
            (sites, &retained),
            (None, None, slots),
            &cancellation,
        )?;
        assert!(selection.proofs.is_empty());
        Ok::<_, ResolutionError>(work.consumed())
    };
    let full = consumed(&document, crate::MAX_RESOLUTION_WORK_LIMIT, None).unwrap();
    let shared = full - document.entities.len();
    assert_eq!(consumed(&document, shared, Some(&slots)).unwrap(), shared);
    assert!(matches!(
        consumed(&document.clone(), shared, Some(&slots)),
        Err(ResolutionError::WorkLimit { .. })
    ));
}
