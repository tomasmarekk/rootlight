//! Service lifecycle controls for optional compiler-program observations.
//! A deterministic provider exercises packet custody and selected-program proof.
//! Legacy captures remain unqualified; no response asserts whole-build authority.

use std::{
    collections::BTreeMap,
    fs,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use rootlight_cancel::CancellationReason;
use rootlight_ir::{
    ExtensionCriticality, FactRef, OccurrenceRole, OccurrenceTarget, RelationEndpoint,
    RelationPredicate, TypeScriptProgramCaptureKind, decode_typescript_compiler_module_envelope,
    decode_typescript_program_capture_envelope, decode_typescript_program_capture_packet,
};
use rootlight_runtime::RuntimePaths;
use serde_json::json;
use tempfile::TempDir;

use super::*;

#[path = "tests/ambient_partial.rs"]
mod ambient_partial;

#[path = "tests/keys.rs"]
mod keys;

#[path = "tests/property.rs"]
mod property;

#[path = "tests/jsx.rs"]
mod jsx;

#[path = "tests/library_keys.rs"]
mod library_keys;

#[path = "tests/local_keys.rs"]
mod local_keys;

#[path = "tests/repositories.rs"]
mod repositories;

#[path = "tests/deep.rs"]
mod deep;

#[path = "tests/projection_provenance.rs"]
mod projection_provenance;

#[path = "tests/javascript.rs"]
mod javascript;

#[path = "tests/umd.rs"]
mod umd;

#[path = "tests/vue_alias_tests.rs"]
mod vue_alias_tests;

#[derive(Clone, Copy)]
enum Mode {
    Capture,
    CertifiedCapture,
    AugmentedCapture,
    AugmentedMismatch,
    AmbientMismatch,
    SiteNotAdmitted,
    Cancel,
    Unavailable,
}

struct MockProvider {
    template: TypeScriptProgramRequest,
    executor: ContentHash,
    mode: Mode,
    calls: AtomicUsize,
    packets: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    extension: &'static str,
}

impl MockProvider {
    fn new(mode: Mode, executor: &[u8]) -> Self {
        Self {
            template: serde_json::from_value(json!({
                "schema": "rootlight.typescript_program_request/1",
                "request_id": "service-template",
                "compiler": {"version": "4.9.5", "bundle_digest": "ab".repeat(32)},
                "profiles": [{"id": "root", "config_path": "tsconfig.json", "options_overrides": {"noEmit": true, "noLib": true}}],
                "sources": [], "libraries": [],
                "limits": {"max_lookups": 128, "max_output_bytes": 65536, "max_program_files": 16, "max_programs": 1}
            })).unwrap(),
            executor: content_hash(executor),
            mode,
            calls: AtomicUsize::new(0),
            packets: Mutex::new(Vec::new()),
            extension: "ts",
        }
    }
}

impl FirstSliceTypeScriptProgramProvider for MockProvider {
    fn identity(&self) -> ContentHash {
        self.executor
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        &self.template
    }

    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            Mode::Cancel => {
                cancellation.cancel(CancellationReason::ClientRequest);
                return Err(cancellation.check().unwrap_err().into());
            }
            Mode::Unavailable => return Err(FirstSliceTypeScriptProgramError::Unavailable),
            Mode::Capture
            | Mode::CertifiedCapture
            | Mode::AugmentedCapture
            | Mode::AugmentedMismatch
            | Mode::AmbientMismatch
            | Mode::SiteNotAdmitted => {}
        }
        let encoded = request.encode(cancellation).unwrap();
        assert_eq!(request.profiles.len(), 1);
        let source = |path: &str| {
            request
                .sources
                .iter()
                .find(|source| source.path == path)
                .unwrap()
        };
        let main_path = format!("main.{}", self.extension);
        let events_path = format!("events.{}", self.extension);
        let main = source(&main_path);
        let literal_start = main.text.find("'./events'").unwrap();
        let literal_end = literal_start + "'./events'".len();
        let suffix = format!(".{}", self.extension);
        let members = request.sources.iter().filter(|source| source.path.ends_with(&suffix)).map(|source| {
            json!({"path": format!("/__rootlight_project__/{}", source.path), "origin": "project", "file_id": source.file_id, "content_hash": source.content_hash})
        }).collect::<Vec<_>>();
        let mut lookups = ["tsconfig.json", main_path.as_str(), events_path.as_str()].into_iter().map(|path| {
            json!({"operation": "read_file", "path": format!("/__rootlight_project__/{path}"), "outcome": "present", "content_hash": source(path).content_hash})
        }).collect::<Vec<_>>();
        lookups.push(json!({"operation": "directory_exists", "path": "/node_modules", "outcome": "not_admitted"}));
        let mut response = json!({
            "schema": "rootlight.typescript_program_result/1", "request_id": request.request_id,
            "compiler_version": request.compiler.version, "bundle_digest": request.compiler.bundle_digest,
            "scope": "compiler_program_only", "lookups": lookups,
            "programs": [{"id": request.profiles[0].id, "config_path": request.profiles[0].config_path,
                "effective_options": request.profiles[0].options_overrides,
                "root_files": [format!("/__rootlight_project__/{main_path}"), format!("/__rootlight_project__/{events_path}")],
                "source_files": members,
                "imports": [{"importer": format!("/__rootlight_project__/{main_path}"),
                    "statement_start": main.text.find("import").unwrap(), "statement_end": literal_end + 1,
                    "literal_start": literal_start, "literal_end": literal_end, "literal": "./events",
                    "target": format!("/__rootlight_project__/{events_path}"), "symbol_declaration_files": [format!("/__rootlight_project__/{events_path}")],
                    "lookup_start": 2, "lookup_end": 3}],
                "diagnostics": [], "lookup_start": 0, "lookup_end": 4}]
        });
        if matches!(
            self.mode,
            Mode::CertifiedCapture
                | Mode::AugmentedCapture
                | Mode::AugmentedMismatch
                | Mode::AmbientMismatch
                | Mode::SiteNotAdmitted
        ) {
            let program = &mut response["programs"][0];
            program["configuration_lookup_end"] = json!(1);
            program["configuration_diagnostics"] = json!([]);
            program["imports"][0]["compiler_import"] = json!(true);
            // This mock reports the deterministic missing-extends diagnostic;
            // real compiler behavior is exercised in the driver's Node suite.
            let config: serde_json::Value =
                serde_json::from_str(&source("tsconfig.json").text).unwrap();
            if config.get("extends").is_some() {
                program["configuration_diagnostics"] = json!([{
                    "code": 5083, "category": "error", "message": "Cannot read inherited configuration."
                }]);
            }
            match self.mode {
                Mode::AugmentedCapture => {
                    program["imports"][0]["symbol_declaration_files"] = json!([
                        "/__rootlight_project__/augmentation.ts",
                        "/__rootlight_project__/events.ts"
                    ])
                }
                Mode::AugmentedMismatch => {
                    program["imports"][0]["symbol_declaration_files"] = json!([
                        "/__rootlight_project__/augmentation.ts",
                        "/__rootlight_project__/main.ts"
                    ])
                }
                Mode::AmbientMismatch => {
                    program["imports"][0]["symbol_declaration_files"] =
                        json!(["/__rootlight_project__/main.ts"])
                }
                Mode::SiteNotAdmitted => program["imports"][0]["lookup_end"] = json!(4),
                _ => {}
            }
        }
        let response = serde_json::to_vec(&response).unwrap();
        decode_typescript_program_result(request, &response, cancellation).unwrap();
        self.packets
            .lock()
            .unwrap()
            .push((encoded, response.clone()));
        Ok(response)
    }
}

fn temporary() -> TempDir {
    #[cfg(target_os = "macos")]
    {
        tempfile::Builder::new()
            .prefix("rl-ts-program-")
            .tempdir_in("/private/tmp")
            .unwrap()
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::tempdir().unwrap()
    }
}

fn fixture() -> TempDir {
    let directory = temporary();
    for (path, text) in [
        ("tsconfig.json", "{\"files\":[\"main.ts\",\"events.ts\"]}\n"),
        (
            "main.ts",
            "// λ😀\nimport { value } from './events';\nexport const observed = value;\n",
        ),
        ("events.ts", "export const value = 1;\n"),
    ] {
        fs::write(directory.path().join(path), text).unwrap();
    }
    directory
}

fn packets(document: &NormalizedIrDocument) -> BTreeMap<String, Vec<u8>> {
    let mut provider = None;
    let mut kinds = std::collections::BTreeSet::new();
    for envelope in document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
    {
        assert_eq!(envelope.version, "1");
        assert_eq!(envelope.criticality, ExtensionCriticality::Noncritical);
        assert!(envelope.evidence.source.is_none());
        assert_eq!(envelope.repository, document.repository);
        assert_eq!(envelope.generation, document.generation);
        let provenance = document
            .provenance
            .iter()
            .find(|row| row.id == envelope.provenance)
            .unwrap();
        assert_eq!(provenance.rule.as_deref(), Some(RULE));
        assert_eq!(provenance.producer_kind, ProducerKind::Compiler);
        assert_eq!(provenance.input_sources.len(), document.files.len());
        for source in &provenance.input_sources {
            assert_eq!(source.repository(), document.repository);
            assert_eq!(source.generation(), document.generation);
            let file = document
                .files
                .iter()
                .find(|file| file.id == source.span().file())
                .unwrap();
            assert_eq!(source.content_hash(), file.content_hash);
            assert_eq!(
                (source.span().start_byte(), source.span().end_byte()),
                (0, file.byte_length)
            );
        }
        let chunk = decode_typescript_program_capture_envelope(envelope).unwrap();
        assert_eq!(chunk.provider, provenance.build_context.digest());
        if let Some(expected) = provider {
            assert_eq!(chunk.provider, expected);
        }
        provider = Some(chunk.provider);
        kinds.insert(match chunk.kind {
            TypeScriptProgramCaptureKind::Request => "request",
            TypeScriptProgramCaptureKind::Response => "response",
        });
    }
    let Some(provider) = provider else {
        return BTreeMap::new();
    };
    assert_eq!(
        kinds,
        std::collections::BTreeSet::from(["request", "response"])
    );
    [
        ("request", TypeScriptProgramCaptureKind::Request),
        ("response", TypeScriptProgramCaptureKind::Response),
    ]
    .into_iter()
    .map(|(name, kind)| {
        (
            name.to_owned(),
            decode_typescript_program_capture_packet(&document.extensions, kind, provider).unwrap(),
        )
    })
    .collect()
}

fn assert_unqualified_import(document: &NormalizedIrDocument) {
    let importer = document
        .files
        .iter()
        .find(|file| file.path == "main.ts")
        .unwrap();
    let target_file = document
        .files
        .iter()
        .find(|file| file.path == "events.ts")
        .unwrap();
    let imports = document
        .occurrences
        .iter()
        .filter(|row| {
            row.file == importer.id
                && row.role == OccurrenceRole::ImportUse
                && row.syntax_kind == "typescript.native_import.import"
        })
        .collect::<Vec<_>>();
    assert_eq!(imports.len(), 1);
    let site = imports[0];
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("the ordinary indexed-snapshot import remains resolved");
    };
    let target = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(target.kind, EntityKind::Module);
    assert_eq!(
        target.container,
        Some(rootlight_ir::ContainerRef::File(target_file.id))
    );
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Imports
                && edge.subject == RelationEndpoint::Occurrence(site.id)
                && edge.object == RelationEndpoint::Entity(symbol))
            .count(),
        1
    );
    let gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.detail == "typescript-module-import-build-context-unverified"
                && gap.source == site.source
        })
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].source, site.source);
    assert_eq!(
        gaps[0].reason,
        rootlight_ir::SkippedRegionReason::MissingBuildContext
    );
}

const SELECTED_PROGRAMS_RULE: &str = "typescript-compiler-module-v1.host-selected-programs";

fn assert_selected_program_import(document: &NormalizedIrDocument) -> SourceRef {
    let importer = document
        .files
        .iter()
        .find(|file| file.path == "main.ts")
        .unwrap();
    let target_file = document
        .files
        .iter()
        .find(|file| file.path == "events.ts")
        .unwrap();
    let config = document
        .files
        .iter()
        .find(|file| file.path == "tsconfig.json")
        .unwrap();
    let sites = document
        .occurrences
        .iter()
        .filter(|site| {
            site.file == importer.id
                && site.role == OccurrenceRole::ImportUse
                && site.syntax_kind == "typescript.native_import.import"
        })
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 1);
    let site = sites[0];
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("selected compiler program resolves the actual native module import");
    };
    let target = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(target.kind, EntityKind::Module);
    assert_eq!(
        target.container,
        Some(rootlight_ir::ContainerRef::File(target_file.id))
    );
    let edges = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Imports
                && edge.subject == RelationEndpoint::Occurrence(site.id)
                && edge.object == RelationEndpoint::Entity(symbol)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1);
    let edge = edges[0];
    assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
    let envelopes = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE)
        .collect::<Vec<_>>();
    assert_eq!(envelopes.len(), 1);
    let envelope = envelopes[0];
    assert_eq!(envelope.repository, document.repository);
    assert_eq!(envelope.generation, document.generation);
    assert_eq!(envelope.evidence.source.as_ref(), Some(&site.source));
    let proof = decode_typescript_compiler_module_envelope(envelope).unwrap();
    assert_eq!(proof.module, "./events");
    assert_eq!(proof.target.repository(), document.repository);
    assert_eq!(proof.target.generation(), document.generation);
    assert_eq!(proof.target.content_hash(), target_file.content_hash);
    assert_eq!(
        proof.target.span(),
        SourceSpan::new(target_file.id, 0, target_file.byte_length).unwrap()
    );
    assert_eq!(proof.profiles.len(), 1);
    assert_eq!(proof.profiles[0].id, "root");
    assert_eq!(proof.profiles[0].configuration_sources.len(), 1);
    let configuration = &proof.profiles[0].configuration_sources[0];
    assert_eq!(
        configuration.span(),
        SourceSpan::new(config.id, 0, config.byte_length).unwrap()
    );
    assert_eq!(configuration.content_hash(), config.content_hash);
    assert_eq!(configuration.generation(), document.generation);
    assert_eq!(proof.profiles[0].lookups.len(), 2);
    assert!(proof.profiles[0].lookups.iter().any(|lookup| {
        lookup.path == "/__rootlight_project__/events.ts"
            && lookup.source.as_ref() == Some(&proof.target)
    }));
    let compiler = document
        .provenance
        .iter()
        .find(|row| row.id == envelope.provenance)
        .unwrap();
    assert_eq!(compiler.producer_kind, ProducerKind::Compiler);
    assert_eq!(proof.context, compiler.build_context.digest());
    assert_eq!(proof.bundle, compiler.binary_digest);
    assert!(
        envelope
            .evidence
            .derivation
            .contains(&FactRef::Fact(compiler.id))
    );
    for captured in document
        .extensions
        .iter()
        .filter(|row| row.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
    {
        assert!(
            envelope
                .evidence
                .derivation
                .contains(&FactRef::Fact(captured.id))
        );
    }
    for provenance in [site.provenance, edge.provenance] {
        let rule = document
            .provenance
            .iter()
            .find(|row| row.id == provenance)
            .unwrap();
        assert_eq!(rule.producer_kind, ProducerKind::Rule);
        assert_eq!(rule.rule.as_deref(), Some(SELECTED_PROGRAMS_RULE));
        assert!(
            rule.derivation_parents
                .contains(&FactRef::Fact(envelope.id))
        );
    }
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.detail == "typescript-module-import-build-context-unverified"
            && gap.source == site.source
    }));
    site.source.clone()
}

fn assert_selected_program_proof_absent(document: &NormalizedIrDocument) {
    assert_unqualified_import(document);
    assert!(!document.extensions.iter().any(|envelope| {
        envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
    }));
    for relation in document
        .relations
        .iter()
        .filter(|relation| relation.predicate == RelationPredicate::Imports)
    {
        let provenance = document
            .provenance
            .iter()
            .find(|row| row.id == relation.provenance)
            .unwrap();
        assert_ne!(provenance.rule.as_deref(), Some(SELECTED_PROGRAMS_RULE));
    }
    for site in document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::ImportUse)
    {
        let provenance = document
            .provenance
            .iter()
            .find(|row| row.id == site.provenance)
            .unwrap();
        assert_ne!(provenance.rule.as_deref(), Some(SELECTED_PROGRAMS_RULE));
    }
}

#[test]
fn selected_compiler_import_survives_durable_noop_and_reopen_with_exact_packets() {
    let directory = fixture();
    let state = temporary();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let cancellation = Cancellation::new();
    let provider = Arc::new(MockProvider::new(
        Mode::CertifiedCapture,
        b"selected-executor",
    ));
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_selected_program_import(snapshot.document());
    let expected = packets(snapshot.document());
    let response: serde_json::Value = serde_json::from_slice(&expected["response"]).unwrap();
    assert_eq!(response["lookups"][3]["outcome"], "not_admitted");
    assert_eq!(response["programs"][0]["configuration_lookup_end"], 1);
    assert_eq!(response["programs"][0]["imports"][0]["lookup_end"], 3);
    {
        let observed = provider.packets.lock().unwrap();
        assert_eq!(expected["request"], observed[0].0);
        assert_eq!(expected["response"], observed[0].1);
    }
    drop(snapshot);
    assert_eq!(
        service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation,
        generation
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    drop(service);
    let mut reopened = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let snapshot = reopened.loaded_generation_snapshot(generation).unwrap();
    assert_selected_program_import(snapshot.document());
    assert_eq!(packets(snapshot.document()), expected);
    drop(snapshot);
    reopened
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    assert_eq!(
        reopened
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation,
        generation
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn replacing_certified_provider_with_legacy_capture_restores_import_gap() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let selected = Arc::new(MockProvider::new(
        Mode::CertifiedCapture,
        b"selected-executor",
    ));
    service
        .configure_typescript_program_provider(Some(selected.clone()), &cancellation)
        .unwrap();
    let qualified = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(qualified).unwrap();
    assert_selected_program_import(snapshot.document());
    drop(snapshot);
    let legacy = Arc::new(MockProvider::new(Mode::Capture, b"legacy-executor"));
    service
        .configure_typescript_program_provider(Some(legacy.clone()), &cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    assert_ne!(generation, qualified);
    assert_eq!(selected.calls.load(Ordering::SeqCst), 1);
    assert_eq!(legacy.calls.load(Ordering::SeqCst), 1);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_selected_program_proof_absent(snapshot.document());
    let retained = packets(snapshot.document());
    let response: serde_json::Value = serde_json::from_slice(&retained["response"]).unwrap();
    assert!(
        response["programs"][0]
            .get("configuration_lookup_end")
            .is_none()
    );
}

#[test]
fn config_source_change_refuses_stale_selected_program_import_proof() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let provider = Arc::new(MockProvider::new(
        Mode::CertifiedCapture,
        b"selected-executor",
    ));
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let first = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(first).unwrap();
    assert_selected_program_import(snapshot.document());
    drop(snapshot);
    fs::write(
        directory.path().join("tsconfig.json"),
        "{\"extends\":\"./missing-base.json\",\"files\":[\"main.ts\",\"events.ts\"]}\n",
    )
    .unwrap();
    let changed = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    assert_ne!(changed, first);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    let snapshot = service.loaded_generation_snapshot(changed).unwrap();
    assert_selected_program_proof_absent(snapshot.document());
    let retained = packets(snapshot.document());
    let response: serde_json::Value = serde_json::from_slice(&retained["response"]).unwrap();
    assert_eq!(
        response["programs"][0]["configuration_diagnostics"][0]["code"],
        5083
    );
    drop(snapshot);
    assert_eq!(
        service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation,
        changed
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn checker_mismatch_and_site_local_unadmitted_lookup_preserve_import_gap() {
    for mode in [Mode::AmbientMismatch, Mode::SiteNotAdmitted] {
        let directory = fixture();
        let cancellation = Cancellation::new();
        let provider = Arc::new(MockProvider::new(mode, b"refused-selected-executor"));
        let mut service = FirstSliceService::new(4).unwrap();
        service
            .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
            .unwrap();
        let generation = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        assert_selected_program_proof_absent(snapshot.document());
        assert_eq!(packets(snapshot.document()).len(), 2);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn augmented_module_requires_the_physical_target_without_binding_imported_names() {
    let mut expected_non_module_edges = None;
    for (mode, accepted) in [
        (Mode::AugmentedCapture, true),
        (Mode::AugmentedMismatch, false),
    ] {
        let directory = fixture();
        fs::write(
            directory.path().join("augmentation.ts"),
            "import './events';\ndeclare module './events' { interface Event { detail: string } }\n",
        )
        .unwrap();
        let cancellation = Cancellation::new();
        let provider = Arc::new(MockProvider::new(mode, b"augmented-selected-executor"));
        let mut service = FirstSliceService::new(4).unwrap();
        service
            .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
            .unwrap();
        let generation = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        if accepted {
            assert_selected_program_import(document);
        } else {
            assert_selected_program_proof_absent(document);
        }
        let non_module_edges =
            [RelationPredicate::RefersTo, RelationPredicate::Calls].map(|predicate| {
                document
                    .relations
                    .iter()
                    .filter(|relation| relation.predicate == predicate)
                    .count()
            });
        if let Some(expected) = expected_non_module_edges {
            assert_eq!(non_module_edges, expected);
        } else {
            expected_non_module_edges = Some(non_module_edges);
        }
        let response: serde_json::Value =
            serde_json::from_slice(&packets(document)["response"]).unwrap();
        assert_eq!(
            response["programs"][0]["imports"][0]["symbol_declaration_files"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn selected_compiler_proof_respects_the_exact_extension_budget() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let make_service = |extension_budget: Option<usize>| {
        let mut service = FirstSliceService::new(4).unwrap();
        if let Some(extension_budget) = extension_budget {
            let current = &service.analysis_limits;
            let mut ir = current.ir().clone();
            ir.max_total_extension_bytes = extension_budget;
            let mut limited = AnalysisLimits::new(
                current.max_source_bytes(),
                current.max_syntax_nodes(),
                current.max_syntax_depth(),
                current.max_embedded_ranges(),
                current.max_reported_memory_bytes(),
                current.syntax_stream().clone(),
                current.ir_stream().clone(),
                ir,
            )
            .unwrap();
            if let Some(project) = current.project() {
                limited = limited.with_project_limits(project);
            }
            service.analysis_limits = limited;
        }
        service
            .configure_typescript_program_provider(
                Some(Arc::new(MockProvider::new(
                    Mode::CertifiedCapture,
                    b"bounded-selected-executor",
                ))),
                &cancellation,
            )
            .unwrap();
        service
    };
    let mut service = make_service(None);
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_selected_program_import(snapshot.document());
    let exact_budget =
        rootlight_ir::IrDocumentUsage::measure(snapshot.document(), service.analysis_limits.ir())
            .unwrap()
            .total_extension_bytes();
    drop(snapshot);
    for (budget, accepted) in [(exact_budget, true), (exact_budget - 1, false)] {
        let mut service = make_service(Some(budget));
        let generation = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        if accepted {
            assert_selected_program_import(document);
        } else {
            assert_selected_program_proof_absent(document);
        }
        let usage =
            rootlight_ir::IrDocumentUsage::measure(document, service.analysis_limits.ir()).unwrap();
        assert!(usage.total_extension_bytes() <= budget);
        assert_eq!(packets(document).len(), 2);
    }
}

#[test]
fn selected_compiler_import_rebinds_after_target_edit() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let provider = Arc::new(MockProvider::new(
        Mode::CertifiedCapture,
        b"edited-selected-executor",
    ));
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let first = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(first).unwrap();
    assert_selected_program_import(snapshot.document());
    let target_hash = |document: &NormalizedIrDocument| {
        let envelope = document
            .extensions
            .iter()
            .find(|envelope| {
                envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
            })
            .unwrap();
        rootlight_ir::decode_typescript_compiler_module_envelope(envelope)
            .unwrap()
            .target
            .content_hash()
    };
    let old_hash = target_hash(snapshot.document());
    drop(snapshot);
    fs::write(
        directory.path().join("events.ts"),
        "export const value = 200;\n",
    )
    .unwrap();
    let changed = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    assert_ne!(changed, first);
    let snapshot = service.loaded_generation_snapshot(changed).unwrap();
    assert_selected_program_import(snapshot.document());
    assert_ne!(target_hash(snapshot.document()), old_hash);
    drop(snapshot);
    assert_eq!(
        service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation,
        changed
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn selected_compiler_import_maps_utf16_main_and_config_to_physical_sources() {
    let directory = fixture();
    let main = "// λ😀\nimport { value } from './events';\nexport const observed = value;\n";
    let config = "{\"files\":[\"main.ts\",\"events.ts\"]}\n";
    let utf16 = |text: &str| {
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    };
    let main_bytes = utf16(main);
    let config_bytes = utf16(config);
    fs::write(directory.path().join("main.ts"), &main_bytes).unwrap();
    fs::write(directory.path().join("tsconfig.json"), &config_bytes).unwrap();
    let cancellation = Cancellation::new();
    let provider = Arc::new(MockProvider::new(
        Mode::CertifiedCapture,
        b"utf16-selected-executor",
    ));
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(Some(provider), &cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let statement = assert_selected_program_import(snapshot.document());
    let statement_start = main.find("import").unwrap();
    let statement_end = main.find("'./events';").unwrap() + "'./events';".len();
    let start = 2 + main[..statement_start].encode_utf16().count() * 2;
    let end = 2 + main[..statement_end].encode_utf16().count() * 2;
    assert_eq!(
        (statement.span().start_byte(), statement.span().end_byte()),
        (u64::try_from(start).unwrap(), u64::try_from(end).unwrap())
    );
    let envelope = snapshot
        .document()
        .extensions
        .iter()
        .find(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE)
        .unwrap();
    let proof = decode_typescript_compiler_module_envelope(envelope).unwrap();
    let literal_start = main.find("'./events'").unwrap();
    let literal_end = literal_start + "'./events'".len();
    assert_eq!(
        (proof.literal.start_byte(), proof.literal.end_byte()),
        (
            u64::try_from(2 + main[..literal_start].encode_utf16().count() * 2).unwrap(),
            u64::try_from(2 + main[..literal_end].encode_utf16().count() * 2).unwrap(),
        )
    );
    let configuration = proof.profiles[0].configuration_sources[0].clone();
    let retained = packets(snapshot.document());
    let request: TypeScriptProgramRequest = serde_json::from_slice(&retained["request"]).unwrap();
    assert_eq!(
        request
            .sources
            .iter()
            .find(|source| source.path == "main.ts")
            .unwrap()
            .text,
        main
    );
    assert_eq!(
        request
            .sources
            .iter()
            .find(|source| source.path == "tsconfig.json")
            .unwrap()
            .text,
        config
    );
    drop(snapshot);
    let read = service
        .source_read_with_options_and_budget(
            generation,
            vec![statement, configuration],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &cancellation,
        )
        .unwrap();
    assert!(read.data.execution.is_complete());
    assert_eq!(read.data.chunks.len(), 2);
    assert_eq!(read.data.chunks[0].bytes, main_bytes[start..end]);
    assert_eq!(read.data.chunks[1].bytes, config_bytes);
}

#[test]
fn structural_index_captures_packets_and_unchanged_noop_reuses_them() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let provider = Arc::new(MockProvider::new(Mode::Capture, b"executor-1"));
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let first = service
        .index_repository(directory.path(), &cancellation)
        .unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    let snapshot = service
        .loaded_generation_snapshot(first.generation)
        .unwrap();
    assert_unqualified_import(snapshot.document());
    let retained = packets(snapshot.document());
    assert_eq!(retained.len(), 2);
    let observed = provider.packets.lock().unwrap();
    assert_eq!(retained["request"], observed[0].0);
    assert_eq!(retained["response"], observed[0].1);
    let request: TypeScriptProgramRequest = serde_json::from_slice(&retained["request"]).unwrap();
    let main = request
        .sources
        .iter()
        .find(|source| source.path == "main.ts")
        .unwrap();
    assert_eq!(
        main.text.as_bytes(),
        fs::read(directory.path().join("main.ts")).unwrap()
    );
    assert!(
        request
            .sources
            .iter()
            .any(|source| source.path == "tsconfig.json")
    );
    drop(observed);
    drop(snapshot);
    let unchanged = service
        .index_repository(directory.path(), &cancellation)
        .unwrap();
    assert_eq!(unchanged.generation, first.generation);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn executor_and_template_only_changes_defeat_early_noop_reuse() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let first = Arc::new(MockProvider::new(Mode::Capture, b"executor-1"));
    service
        .configure_typescript_program_provider(Some(first.clone()), &cancellation)
        .unwrap();
    let generation1 = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let second = Arc::new(MockProvider::new(Mode::Capture, b"executor-2"));
    service
        .configure_typescript_program_provider(Some(second.clone()), &cancellation)
        .unwrap();
    let generation2 = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    assert_ne!(generation1, generation2);
    let mut configured = MockProvider::new(Mode::Capture, b"executor-2");
    configured.template.profiles[0]
        .options_overrides
        .insert("strict".to_owned(), json!(true));
    let third = Arc::new(configured);
    service
        .configure_typescript_program_provider(Some(third.clone()), &cancellation)
        .unwrap();
    let generation3 = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    assert_ne!(generation2, generation3);
    for provider in [&first, &second, &third] {
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
    let snapshot = service.loaded_generation_snapshot(generation3).unwrap();
    assert_unqualified_import(snapshot.document());
    let retained = packets(snapshot.document());
    let request: TypeScriptProgramRequest = serde_json::from_slice(&retained["request"]).unwrap();
    assert_eq!(request.profiles[0].options_overrides["strict"], json!(true));
    drop(snapshot);
    assert_eq!(
        service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation,
        generation3
    );
    assert_eq!(third.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn durable_reopen_preserves_exact_compiler_packets_and_noop_generation() {
    let directory = fixture();
    let state = temporary();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let cancellation = Cancellation::new();
    let provider = Arc::new(MockProvider::new(Mode::Capture, b"durable-executor"));
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_unqualified_import(snapshot.document());
    let expected = packets(snapshot.document());
    drop(snapshot);
    drop(service);
    let mut reopened = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let snapshot = reopened.loaded_generation_snapshot(generation).unwrap();
    assert_unqualified_import(snapshot.document());
    assert_eq!(packets(snapshot.document()), expected);
    drop(snapshot);
    reopened
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    assert_eq!(
        reopened
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation,
        generation
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn provider_cancellation_propagates_without_publishing_or_clearing_old_gaps() {
    let directory = fixture();
    let mut service = FirstSliceService::new(4).unwrap();
    let baseline = service
        .index_repository(directory.path(), &Cancellation::new())
        .unwrap()
        .generation;
    let provider = Arc::new(MockProvider::new(Mode::Cancel, b"cancel-executor"));
    service
        .configure_typescript_program_provider(Some(provider.clone()), &Cancellation::new())
        .unwrap();
    let cancelled = Cancellation::new();
    assert!(matches!(
        service.index_repository(directory.path(), &cancelled),
        Err(FirstSliceError::Cancelled(
            CancellationReason::ClientRequest
        ))
    ));
    assert_eq!(service.active_generation(), Some(baseline));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_unqualified_import(snapshot.document());
    assert!(packets(snapshot.document()).is_empty());
    drop(snapshot);
    assert!(matches!(
        service.configure_typescript_program_provider(None, &cancelled),
        Err(FirstSliceError::Cancelled(
            CancellationReason::ClientRequest
        ))
    ));
}

#[test]
fn unavailable_provider_fails_without_publishing_or_certifying_the_existing_import() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let baseline = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let provider = Arc::new(MockProvider::new(
        Mode::Unavailable,
        b"unavailable-executor",
    ));
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    assert!(matches!(
        service.index_repository(directory.path(), &cancellation),
        Err(FirstSliceError::Adapter)
    ));
    assert_eq!(service.active_generation(), Some(baseline));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_unqualified_import(snapshot.document());
    assert!(packets(snapshot.document()).is_empty());
}

#[test]
fn configured_provider_rejects_template_switch_after_the_exact_hashed_snapshot() {
    struct SwitchingProvider {
        first: TypeScriptProgramRequest,
        second: TypeScriptProgramRequest,
        reads: AtomicUsize,
    }

    impl FirstSliceTypeScriptProgramProvider for SwitchingProvider {
        fn identity(&self) -> ContentHash {
            content_hash(b"switching-template-executor")
        }

        fn request_template(&self) -> &TypeScriptProgramRequest {
            if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                &self.first
            } else {
                &self.second
            }
        }

        fn capture(
            &self,
            _request: &TypeScriptProgramRequest,
            _cancellation: &Cancellation,
        ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
            Err(FirstSliceTypeScriptProgramError::Unavailable)
        }
    }

    let first = MockProvider::new(Mode::Capture, b"template").template;
    let mut second = first.clone();
    second.profiles[0]
        .options_overrides
        .insert("strict".to_owned(), json!(true));
    let provider = Arc::new(SwitchingProvider {
        first,
        second,
        reads: AtomicUsize::new(0),
    });
    let configured = ConfiguredProvider::new(provider.clone(), &Cancellation::new()).unwrap();
    assert_eq!(provider.reads.load(Ordering::SeqCst), 1);
    assert!(matches!(
        configured.identity(),
        Err(FirstSliceError::Identity)
    ));
    assert_eq!(provider.reads.load(Ordering::SeqCst), 2);
}

struct SnapshotProbe {
    legacy: MockProvider,
    snapshots: Mutex<Vec<(String, SourceRef, Vec<u8>)>>,
}

impl FirstSliceTypeScriptProgramProvider for SnapshotProbe {
    fn identity(&self) -> ContentHash {
        self.legacy.identity()
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        self.legacy.request_template()
    }

    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        self.legacy.capture(request, cancellation)
    }

    fn capture_with_project_snapshots(
        &self,
        request: &TypeScriptProgramRequest,
        repository: RepositoryId,
        generation: GenerationId,
        sources: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        assert_eq!(sources.len(), request.sources.len());
        let mut recorded = self.snapshots.lock().unwrap();
        assert!(recorded.is_empty());
        for (source, encoded) in sources.iter().zip(&request.sources) {
            let current = source.source_ref();
            assert_eq!(current.repository(), repository);
            assert_eq!(current.generation(), generation);
            assert_eq!(current.span().start_byte(), 0);
            assert_eq!(
                current.span().end_byte(),
                u64::try_from(source.bytes().len()).unwrap()
            );
            assert_eq!(content_hash(source.bytes()), current.content_hash());
            assert_eq!(source.path().as_str(), encoded.path);
            assert_eq!(current.span().file().to_string(), encoded.file_id);
            assert_eq!(current.content_hash().to_string(), encoded.content_hash);
            recorded.push((
                encoded.path.clone(),
                current.clone(),
                source.bytes().to_vec(),
            ));
        }
        drop(recorded);
        self.capture(request, cancellation)
    }
}

#[test]
fn configured_capture_routes_immutable_native_snapshots_with_exact_legacy_packets() {
    let directory = fixture();
    let text = "// λ😀\r\nexport const value = 1;\r\n";
    let utf16 = [0xff, 0xfe]
        .into_iter()
        .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
        .collect::<Vec<_>>();
    fs::write(directory.path().join("events.ts"), &utf16).unwrap();
    let provider = Arc::new(SnapshotProbe {
        legacy: MockProvider::new(Mode::Capture, b"same-stock-executor"),
        snapshots: Mutex::default(),
    });
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(3).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let receipt = service
        .index_repository(directory.path(), &cancellation)
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let retained = packets(document);
    let routed = provider.snapshots.lock().unwrap();
    assert_eq!(
        routed.len(),
        3,
        "the service did not dispatch current immutable snapshots"
    );
    for (path, reference, raw) in routed.iter() {
        assert_eq!(reference.repository(), document.repository);
        assert_eq!(reference.generation(), document.generation);
        let file = document
            .files
            .iter()
            .find(|file| file.path == *path)
            .unwrap();
        assert_eq!(reference.span().file(), file.id);
        assert_eq!(reference.content_hash(), file.content_hash);
        assert_eq!(raw, &fs::read(directory.path().join(path)).unwrap());
    }
    let utf16_source = routed
        .iter()
        .find(|(path, _, _)| path == "events.ts")
        .unwrap();
    assert_eq!(utf16_source.2, utf16);
    let request: TypeScriptProgramRequest = serde_json::from_slice(&retained["request"]).unwrap();
    let encoded = request
        .sources
        .iter()
        .find(|source| source.path == "events.ts")
        .unwrap();
    assert_eq!(encoded.text, text);
    assert_ne!(encoded.text.as_bytes(), utf16);
    let stock = MockProvider::new(Mode::Capture, b"same-stock-executor");
    let legacy_response = stock
        .capture_with_project_snapshots(
            &request,
            document.repository,
            document.generation,
            &[],
            &cancellation,
        )
        .unwrap();
    assert_eq!(provider.identity(), stock.identity());
    assert_eq!(retained["request"], request.encode(&cancellation).unwrap());
    assert_eq!(retained["response"], legacy_response);
    assert_eq!(provider.legacy.calls.load(Ordering::SeqCst), 1);
    assert_eq!(stock.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        provider.legacy.packets.lock().unwrap()[0],
        (retained["request"].clone(), retained["response"].clone())
    );
}
