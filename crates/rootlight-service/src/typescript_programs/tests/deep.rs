//! Compiler import proofs compose with real deep project output and native facts.
//! The in-process frontend supplies fixture admission, not native-isolation proof;
//! the compiler response remains a deterministic observation over captured text.

use super::*;

struct PartitionedProject;

impl FirstSliceProjectAnalyzer for PartitionedProject {
    fn provider_identity(&self) -> ContentHash {
        crate::tests::typescript_computed_methods::source_project().provider_identity()
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        let analyzer = crate::tests::typescript_computed_methods::source_project();
        let mut documents = Vec::new();
        for inputs in request.inputs().chunks(1) {
            let output = analyzer.analyze(
                FirstSliceProjectAnalysisRequest { inputs, ..request },
                cancellation,
            )?;
            documents.extend(output.into_parts().0);
        }
        Ok(FirstSliceProjectAnalysis::new_partitioned(documents, true))
    }
}

fn assert_native_deep_authority(document: &NormalizedIrDocument) {
    let importer = document
        .files
        .iter()
        .find(|file| file.path == "main.ts")
        .unwrap();
    let file_producer = document
        .provenance
        .iter()
        .find(|row| row.id == importer.provenance)
        .unwrap();
    assert_eq!(file_producer.producer_kind, ProducerKind::Derivation);
    assert_eq!(file_producer.tier, AnalysisTier::TierB);
    let native = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .collect::<Vec<_>>();
    assert_eq!(native.len(), 1);
    let native = native[0];
    rootlight_ir::decode_typescript_module_import_envelope(native).unwrap();
    let producer = document
        .provenance
        .iter()
        .find(|row| row.id == native.provenance)
        .unwrap();
    assert_eq!(producer.producer_kind, ProducerKind::Parser);
    assert_eq!(producer.tier, AnalysisTier::TierD);
    assert_ne!(producer.id, importer.provenance);
    let source = native.evidence.source.as_ref().unwrap();
    assert_eq!(source.span().file(), importer.id);
    assert_eq!(source.content_hash(), importer.content_hash);
    assert_eq!(producer.input_sources.len(), 1);
    assert_eq!(
        producer.input_sources[0].span(),
        SourceSpan::new(importer.id, 0, importer.byte_length).unwrap()
    );
    assert_eq!(
        producer.input_sources[0].content_hash(),
        importer.content_hash
    );
}

pub(super) fn native_deep_fixture() -> (NormalizedIrDocument, Vec<RustSourceInput>) {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(PartitionedProject)),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(directory.path(), FirstSliceIndexMode::Deep, &cancellation)
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document().clone();
    assert_native_deep_authority(&document);
    let sources = document
        .files
        .iter()
        .map(|file| RustSourceInput {
            snapshot: SourceSnapshot::from_persisted(
                document.repository,
                RelativePath::parse(Path::new(&file.path)).unwrap(),
                file.id,
                file.content_hash,
                fs::read(directory.path().join(&file.path)).unwrap(),
            )
            .unwrap(),
            encoding: file.encoding.clone(),
            generated: file.generated,
            origins: Vec::new(),
        })
        .collect();
    (document, sources)
}

fn selected_state(service: &FirstSliceService, generation: GenerationId) -> serde_json::Value {
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    assert_native_deep_authority(document);
    let site = assert_selected_program_import(document);
    let envelope = document
        .extensions
        .iter()
        .find(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE)
        .unwrap();
    let proof = decode_typescript_compiler_module_envelope(envelope).unwrap();
    let source =
        |source: &SourceRef| json!({"span": source.span(), "content_hash": source.content_hash()});
    let files = document.files.iter().map(|file| {
        (&file.path, json!({"content_hash": file.content_hash, "bytes": file.byte_length, "language": file.language}))
    }).collect::<BTreeMap<_, _>>();
    json!({
        "files": files,
        "site": source(&site),
        "literal": proof.literal,
        "module": proof.module,
        "target": source(&proof.target),
        "inventory": proof.inventory,
        "context": proof.context,
        "bundle": proof.bundle,
        "profiles": proof.profiles.iter().map(|profile| json!({
            "id": profile.id,
            "configuration_sources": profile.configuration_sources.iter().map(source).collect::<Vec<_>>(),
            "lookups": profile.lookups.iter().map(|lookup| json!({
                "path": lookup.path, "outcome": lookup.outcome,
                "source": lookup.source.as_ref().map(source),
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

fn compiler_import_deep_lifecycle(root_bound: bool) {
    let directory = fixture();
    let unrelated = fixture();
    let state = temporary();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let cancellation = Cancellation::new();
    let provider = Arc::new(MockProvider::new(
        Mode::CertifiedCapture,
        b"deep-compiler-executor",
    ));
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::new(PartitionedProject),
            &cancellation,
        )
        .unwrap()
    };
    let configure = |service: &mut FirstSliceService| {
        if root_bound {
            service.configure_typescript_program_provider_for_root(
                directory.path(),
                Some(provider.clone()),
                &cancellation,
            )
        } else {
            service.configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        }
        .unwrap();
    };
    let index = |service: &mut FirstSliceService, root: &Path| {
        let receipt = service
            .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        assert!(
            receipt
                .diagnostics
                .iter()
                .all(|row| !row.code.ends_with("-fallback")),
            "TypeScript project analysis must complete without fallback"
        );
        receipt
    };
    let mut service = open();
    let other = index(&mut service, unrelated.path());
    let other_packets = {
        let snapshot = service
            .loaded_generation_snapshot(other.generation)
            .unwrap();
        assert_native_deep_authority(snapshot.document());
        assert_unqualified_import(snapshot.document());
        let packets = packets(snapshot.document());
        assert!(packets.is_empty());
        packets
    };
    configure(&mut service);
    let first = index(&mut service, directory.path());
    assert!(service.active_generation_is_deep(first.repository).unwrap());
    let original = selected_state(&service, first.generation);
    let expected_packets = packets(
        service
            .loaded_generation_snapshot(first.generation)
            .unwrap()
            .document(),
    );
    {
        let observed = provider.packets.lock().unwrap();
        assert_eq!(observed.len(), 1);
        assert_eq!(expected_packets["request"], observed[0].0);
        assert_eq!(expected_packets["response"], observed[0].1);
    }
    assert_eq!(
        index(&mut service, directory.path()).generation,
        first.generation
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    drop(service);
    let mut service = open();
    configure(&mut service);
    assert_eq!(selected_state(&service, first.generation), original);
    assert_eq!(
        packets(
            service
                .loaded_generation_snapshot(first.generation)
                .unwrap()
                .document()
        ),
        expected_packets
    );
    assert_eq!(
        index(&mut service, directory.path()).generation,
        first.generation
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    let target = directory.path().join("events.ts");
    let original_bytes = fs::read(&target).unwrap();
    fs::write(&target, "export const value = 29;\n").unwrap();
    let edited = index(&mut service, directory.path());
    assert_ne!(edited.generation, first.generation);
    let edited_state = selected_state(&service, edited.generation);
    assert_ne!(edited_state, original);
    let rebuilt = service
        .index_repository_with_options(
            directory.path(),
            FirstSliceIndexOptions::clean_rebuild(FirstSliceIndexMode::Deep),
            &cancellation,
        )
        .unwrap();
    assert_eq!(selected_state(&service, rebuilt.generation), edited_state);
    fs::write(&target, original_bytes).unwrap();
    let restored = index(&mut service, directory.path());
    assert_eq!(selected_state(&service, restored.generation), original);
    let rebuilt = service
        .index_repository_with_options(
            directory.path(),
            FirstSliceIndexOptions::clean_rebuild(FirstSliceIndexMode::Deep),
            &cancellation,
        )
        .unwrap();
    assert_eq!(selected_state(&service, rebuilt.generation), original);
    if root_bound {
        assert!(service.active_generation_is_deep(other.repository).unwrap());
        assert_eq!(
            index(&mut service, unrelated.path()).generation,
            other.generation
        );
        assert_eq!(
            packets(
                service
                    .loaded_generation_snapshot(other.generation)
                    .unwrap()
                    .document()
            ),
            other_packets
        );
    }
}

#[test]
fn selected_compiler_import_survives_real_deep_composition_and_updates() {
    let (document, sources) = native_deep_fixture();
    assert_eq!(document.files.len(), sources.len());
    compiler_import_deep_lifecycle(false);
}

#[test]
fn root_bound_compiler_import_survives_deep_reopen_and_preserves_unbound_roots() {
    compiler_import_deep_lifecycle(true);
}
