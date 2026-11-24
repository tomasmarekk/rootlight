//! A native import's parser custody is independent of the current file producer.
//! Forged canonical envelopes exercise compiler admission after real deep
//! composition while preserving the original graph and its referenced producers.

use super::*;

fn native(document: &NormalizedIrDocument) -> rootlight_ir::ExtensionEnvelope {
    let rows = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1);
    rows[0].clone()
}

fn append_envelope(
    document: &mut NormalizedIrDocument,
    original: &rootlight_ir::ExtensionEnvelope,
    provenance: FactId,
) {
    let import = rootlight_ir::decode_typescript_module_import_envelope(original).unwrap();
    document.extensions.push(
        rootlight_ir::new_typescript_module_import_envelope(
            document.repository,
            document.generation,
            provenance,
            original.evidence.source.clone().unwrap(),
            &import,
        )
        .unwrap(),
    );
}

fn refused(mut document: NormalizedIrDocument, sources: &[RustSourceInput]) -> FirstSliceError {
    let before = serde_json::to_vec(&document).unwrap();
    let cancellation = Cancellation::new();
    let provider = ConfiguredProvider::new(
        Arc::new(MockProvider::new(
            Mode::CertifiedCapture,
            b"custody-executor",
        )),
        &cancellation,
    )
    .unwrap();
    let result = provider.capture(
        &mut document,
        sources,
        &analysis_limits(1024 * 1024).unwrap(),
        None,
        &cancellation,
        &mut |_| Ok(()),
    );
    assert_eq!(
        serde_json::to_vec(&document).unwrap(),
        before,
        "refusal must not retain a partial compiler plan"
    );
    assert!(packets(&document).is_empty());
    assert!(!document.extensions.iter().any(|envelope| {
        envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
    }));
    result.unwrap_err()
}

#[test]
fn compiler_projection_rejects_valid_ir_with_forged_native_parser_custody() {
    let (baseline, sources) = deep::native_deep_fixture();
    let envelope = native(&baseline);
    let parser = baseline
        .provenance
        .iter()
        .find(|row| row.id == envelope.provenance)
        .unwrap();
    let source = envelope.evidence.source.as_ref().unwrap();
    let importer = baseline
        .files
        .iter()
        .find(|file| file.id == source.span().file())
        .unwrap();
    let wrong_file = baseline
        .files
        .iter()
        .find(|file| file.path == "events.ts")
        .unwrap()
        .evidence
        .source
        .clone()
        .unwrap();
    assert_eq!(parser.input_sources.len(), 1);
    assert_eq!(parser.evidence_sources, parser.input_sources);
    assert_ne!(source.span(), parser.input_sources[0].span());
    let cases = [
        "derivation producer",
        "javascript producer",
        "tier-b parser",
        "statement-only input",
        "wrong-file input",
        "empty inputs",
        "statement-only evidence",
        "wrong-file evidence",
        "empty evidence",
        "derivation without physical custody",
        "current project file producer",
    ];
    for (case, label) in cases.into_iter().enumerate() {
        let mut document = baseline.clone();
        if case == 10 {
            append_envelope(&mut document, &envelope, importer.provenance);
        } else {
            let mut forged = parser.clone();
            match case {
                0 => forged.producer_kind = ProducerKind::Derivation,
                1 => forged.language = "javascript".to_owned(),
                2 => forged.tier = AnalysisTier::TierB,
                3 => forged.input_sources = vec![source.clone()],
                4 => forged.input_sources = vec![wrong_file.clone()],
                5 => forged.input_sources.clear(),
                6 => forged.evidence_sources = vec![source.clone()],
                7 => forged.evidence_sources = vec![wrong_file.clone()],
                8 => forged.evidence_sources.clear(),
                9 => {
                    forged.input_sources.clear();
                    forged.evidence_sources.clear();
                    forged.derivation_parents = vec![FactRef::Fact(parser.id)];
                }
                _ => unreachable!(),
            }
            forged.id = rootlight_ir::derive_provenance_record_id(&forged).unwrap();
            assert_ne!(forged.id, parser.id, "{label}");
            append_envelope(&mut document, &envelope, forged.id);
            document.provenance.push(forged);
        }
        rootlight_ir::validate_ir_document(
            &document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap_or_else(|error| panic!("valid IR control {label}: {error:?}"));
        assert!(
            matches!(refused(document, &sources), FirstSliceError::Identity),
            "{label}"
        );
    }
}

#[test]
fn compiler_projection_rejects_missing_forged_and_duplicate_producer_identities() {
    let (baseline, sources) = deep::native_deep_fixture();
    let envelope = native(&baseline);
    let parser = baseline
        .provenance
        .iter()
        .find(|row| row.id == envelope.provenance)
        .unwrap();
    for case in 0..4 {
        let mut document = baseline.clone();
        match case {
            0 => append_envelope(&mut document, &envelope, FactId::from_bytes([0xa5; 20])),
            1 => {
                let mut forged = parser.clone();
                forged.id = FactId::from_bytes([0xa6; 20]);
                append_envelope(&mut document, &envelope, forged.id);
                document.provenance.push(forged);
            }
            2 => document.provenance.push(parser.clone()),
            3 => {
                let mut duplicate = parser.clone();
                duplicate.producer_kind = ProducerKind::Derivation;
                document.provenance.push(duplicate);
            }
            _ => unreachable!(),
        }
        let _ = refused(document, &sources);
    }
}

#[test]
fn source_custody_rejects_stale_snapshot_and_file_contexts_atomically() {
    for case in 0..3 {
        let (mut document, mut sources) = deep::native_deep_fixture();
        let index = sources
            .iter()
            .position(|source| source.snapshot.path().as_str() == "main.ts")
            .unwrap();
        let snapshot = &sources[index].snapshot;
        let file = document
            .files
            .iter_mut()
            .find(|file| file.id == snapshot.file())
            .unwrap();
        match case {
            0 => {
                let mut bytes = snapshot.content().to_vec();
                bytes.extend_from_slice(b"\n// changed snapshot\n");
                sources[index].snapshot = SourceSnapshot::from_persisted(
                    document.repository,
                    RelativePath::parse(Path::new("main.ts")).unwrap(),
                    snapshot.file(),
                    content_hash(&bytes),
                    bytes,
                )
                .unwrap();
            }
            1 => {
                let before = serde_json::to_vec(&document).unwrap();
                // Path identity is authenticated before a snapshot can reach
                // compiler admission; the fixture must preserve that boundary.
                assert!(matches!(
                    SourceSnapshot::from_persisted(
                        document.repository,
                        RelativePath::parse(Path::new("different.ts")).unwrap(),
                        snapshot.file(),
                        snapshot.content_hash(),
                        snapshot.content().to_vec(),
                    ),
                    Err(VfsError::PersistedFileIdentityMismatch)
                ));
                assert_eq!(serde_json::to_vec(&document).unwrap(), before);
                assert_eq!(sources[index].snapshot.path().as_str(), "main.ts");
                continue;
            }
            2 => file.byte_length += 1,
            _ => unreachable!(),
        }
        if case != 2 {
            rootlight_ir::validate_ir_document(
                &document,
                &IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .unwrap();
        }
        assert!(
            matches!(refused(document, &sources), FirstSliceError::Identity),
            "context {case}"
        );
    }
}
