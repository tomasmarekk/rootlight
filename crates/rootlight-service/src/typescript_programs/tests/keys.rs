//! Normal service lifecycle coverage for compiler-backed imported unique keys.
//! The deterministic provider supplies transport observations; native Field and
//! definition joins remain production work, without running a compiler in tests.

use super::*;
use rootlight_ir::{EntityRecord, TypeScriptCompilerKey, decode_typescript_compiler_key_envelope};

const MAIN: &str = "// λ😀\nimport type { RemoteKey as LocalKey } from './peer';\nexport type Written = { [LocalKey]?: true; };\n";
const PEER: &str = "// λ😀\nexport declare const RemoteKey: unique symbol;\n";
const KEY_RULE: &str = "typescript-compiler-key-v1.host-selected-programs";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";
const KEY_REFERENCE: &str = "typescript.computed_source_key.reference";

#[derive(Clone, Copy)]
enum KeyMode {
    Complete,
    Legacy,
    Empty,
    MissingSecond,
}

struct KeyProvider {
    template: TypeScriptProgramRequest,
    calls: AtomicUsize,
    exchanges: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    mode: KeyMode,
}

fn interval(text: &str, authored: &str) -> serde_json::Value {
    let start = text.find(authored).unwrap();
    json!({"start": start, "end": start + authored.len()})
}

impl KeyProvider {
    fn new(mode: KeyMode) -> Self {
        let mut profiles = vec![
            json!({"id": "root", "config_path": "tsconfig.json", "options_overrides": {"noEmit": true, "noLib": true}}),
        ];
        if matches!(mode, KeyMode::MissingSecond) {
            profiles.push(json!({"id": "second", "config_path": "tsconfig.json", "options_overrides": {"noEmit": true, "noLib": true}}));
        }
        Self {
            template: serde_json::from_value(json!({
                "schema": "rootlight.typescript_program_request/1", "request_id": "imported-key-template",
                "compiler": {"version": "4.9.5", "bundle_digest": "ab".repeat(32)},
                "profiles": profiles, "sources": [], "libraries": [],
                "limits": {"max_lookups": 128, "max_output_bytes": 65536, "max_program_files": 16, "max_programs": 2}
            })).unwrap(),
            calls: AtomicUsize::new(0),
            exchanges: Mutex::new(Vec::new()),
            mode,
        }
    }
}

impl FirstSliceTypeScriptProgramProvider for KeyProvider {
    fn identity(&self) -> ContentHash {
        content_hash(b"deterministic-imported-unique-key-provider")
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
        let source = |path: &str| {
            request
                .sources
                .iter()
                .find(|source| source.path == path)
                .unwrap()
        };
        let main = &source("main.ts").text;
        let peer = &source("peer.ts").text;
        let literal_start = main.find("'./peer'").unwrap();
        let literal_end = literal_start + "'./peer'".len();
        let members = request.sources.iter().filter(|source| source.path.ends_with(".ts")).map(|source| {
            json!({"path": format!("/__rootlight_project__/{}", source.path), "origin": "project", "file_id": source.file_id, "content_hash": source.content_hash})
        }).collect::<Vec<_>>();
        let mut lookups = Vec::new();
        let mut programs = Vec::new();
        for (index, profile) in request.profiles.iter().enumerate() {
            let start = lookups.len();
            for path in ["tsconfig.json", "main.ts", "peer.ts"] {
                lookups.push(json!({"operation": "read_file", "path": format!("/__rootlight_project__/{path}"), "outcome": "present", "content_hash": source(path).content_hash}));
            }
            let mut program = json!({
                "id": profile.id, "config_path": profile.config_path, "effective_options": profile.options_overrides,
                "root_files": ["/__rootlight_project__/main.ts", "/__rootlight_project__/peer.ts"],
                "source_files": members,
                "imports": [{"importer": "/__rootlight_project__/main.ts",
                    "statement_start": main.find("import").unwrap(), "statement_end": literal_end + 1,
                    "literal_start": literal_start, "literal_end": literal_end, "literal": "./peer",
                    "target": "/__rootlight_project__/peer.ts", "compiler_import": true, "side_effect_only": false,
                    "symbol_declaration_files": ["/__rootlight_project__/peer.ts"], "lookup_start": start + 2, "lookup_end": start + 3}],
                "diagnostics": [], "lookup_start": start, "lookup_end": lookups.len(),
                "configuration_lookup_end": start + 1, "configuration_diagnostics": []
            });
            if !matches!(self.mode, KeyMode::Legacy) {
                let eligible = peer.contains("RemoteKey: unique symbol")
                    && !matches!(self.mode, KeyMode::Empty)
                    && !(matches!(self.mode, KeyMode::MissingSecond) && index == 1);
                program["imported_keys"] = if eligible {
                    let bracketed = main.find("[LocalKey]").unwrap();
                    json!([{
                        "importer": "/__rootlight_project__/main.ts", "property": interval(main, "[LocalKey]?: true"),
                        "bracketed_name": interval(main, "[LocalKey]"),
                        "key_use": {"start": bracketed + 1, "end": bracketed + "[LocalKey]".len() - 1},
                        "import_statement": interval(main, "import type { RemoteKey as LocalKey } from './peer';"),
                        "import_specifier": interval(main, "RemoteKey as LocalKey"),
                        "import_local_name": interval(main, "LocalKey"), "imported_name_span": interval(main, "RemoteKey"),
                        "local_name": "LocalKey", "imported_name": "RemoteKey", "module": "./peer",
                        "target": {"path": "/__rootlight_project__/peer.ts", "declaration": interval(peer, "RemoteKey: unique symbol"),
                            "name": interval(peer, "RemoteKey"), "annotation": interval(peer, "unique symbol")}
                    }])
                } else {
                    json!([])
                };
            }
            programs.push(program);
        }
        let response = serde_json::to_vec(&json!({
            "schema": "rootlight.typescript_program_result/1", "request_id": request.request_id,
            "compiler_version": request.compiler.version, "bundle_digest": request.compiler.bundle_digest,
            "programs": programs, "lookups": lookups, "scope": "compiler_program_only"
        })).unwrap();
        decode_typescript_program_result(request, &response, cancellation).unwrap();
        self.exchanges
            .lock()
            .unwrap()
            .push((request.encode(cancellation).unwrap(), response.clone()));
        Ok(response)
    }
}

fn key_fixture() -> TempDir {
    let directory = temporary();
    for (path, text) in [
        ("tsconfig.json", "{\"files\":[\"main.ts\",\"peer.ts\"]}\n"),
        ("main.ts", MAIN),
        ("peer.ts", PEER),
    ] {
        fs::write(directory.path().join(path), text).unwrap();
    }
    directory
}

fn field(document: &NormalizedIrDocument) -> &EntityRecord {
    let fields = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Field && entity.canonical_name == "<computed-property>"
        })
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), 1);
    fields[0]
}

fn neutral_contains(
    document: &NormalizedIrDocument,
    symbol: rootlight_ids::SymbolId,
) -> Vec<rootlight_ids::FactId> {
    // Provider registration creates a generation; compare native relation identity
    // after removing only that generation's recipe inputs.
    let neutral = rootlight_ir::GenerationNeutralFactIdIndex::new(
        document,
        &IrLimits::default(),
        &rootlight_ir::ExtensionSupport::default(),
        || true,
    )
    .unwrap();
    document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.object == RelationEndpoint::Entity(symbol)
        })
        .map(|edge| neutral.get(edge.id).unwrap())
        .collect()
}

fn module_is_selected(document: &NormalizedIrDocument) {
    let imports = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "typescript.native_import.import")
        .collect::<Vec<_>>();
    assert_eq!(imports.len(), 1);
    assert!(matches!(
        imports[0].target,
        OccurrenceTarget::Resolved { .. }
    ));
    let provenance = document
        .provenance
        .iter()
        .find(|row| row.id == imports[0].provenance)
        .unwrap();
    assert_eq!(provenance.rule.as_deref(), Some(SELECTED_PROGRAMS_RULE));
    assert_eq!(
        document
            .extensions
            .iter()
            .filter(
                |envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
            )
            .count(),
        1
    );
}

fn assert_key_unqualified(document: &NormalizedIrDocument) {
    module_is_selected(document);
    assert!(
        !document
            .extensions
            .iter()
            .any(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE)
    );
    let property = field(document).evidence.source.as_ref().unwrap();
    let gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == KEY_GAP && &gap.source == property)
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].domain, rootlight_ir::FactDomain::Relations);
    let keys = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == KEY_REFERENCE)
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), 1);
    assert!(matches!(
        keys[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(keys[0].id))
    );
}

fn assert_key_selected(document: &NormalizedIrDocument) -> TypeScriptCompilerKey {
    module_is_selected(document);
    let envelopes = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE)
        .collect::<Vec<_>>();
    assert_eq!(envelopes.len(), 1);
    let envelope = envelopes[0];
    let proof = decode_typescript_compiler_key_envelope(envelope).unwrap();
    let written = field(document);
    assert_eq!(proof.field, written.id);
    let property = written.evidence.source.as_ref().unwrap();
    assert_eq!(envelope.evidence.source.as_ref(), Some(property));
    let target = document
        .entities
        .iter()
        .find(|entity| entity.id == proof.target)
        .unwrap();
    assert_eq!(target.kind, EntityKind::Variable);
    assert_eq!(target.canonical_name, "RemoteKey");
    assert_eq!(proof.local_name, "LocalKey");
    assert_eq!(proof.imported_name, "RemoteKey");
    for (symbol, span) in [
        (written.id, proof.bracketed_name),
        (target.id, proof.declaration_name.span()),
    ] {
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition
                    && site.source.span() == span
                    && site.target == OccurrenceTarget::Resolved { symbol })
                .count(),
            1
        );
    }
    let module = document
        .extensions
        .iter()
        .find(|extension| extension.id == proof.module_proof)
        .unwrap();
    let module_proof = decode_typescript_compiler_module_envelope(module).unwrap();
    assert_eq!(
        module.evidence.source.as_ref(),
        Some(&proof.import_statement)
    );
    assert_eq!(module_proof.module, "./peer");
    assert_eq!(
        module_proof.target.span().file(),
        proof.declaration.span().file()
    );
    let compiler = document
        .provenance
        .iter()
        .find(|row| row.id == envelope.provenance)
        .unwrap();
    assert_eq!(compiler.producer_kind, ProducerKind::Compiler);
    assert_eq!(compiler.id, module.provenance);
    assert!(
        envelope
            .evidence
            .derivation
            .contains(&FactRef::Fact(module.id))
    );
    assert!(
        envelope
            .evidence
            .derivation
            .contains(&FactRef::Fact(compiler.id))
    );
    let keys = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == KEY_REFERENCE && site.source.span() == proof.key_use)
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), 1);
    let key = keys[0];
    assert_eq!(key.target, OccurrenceTarget::Resolved { symbol: target.id });
    let edges = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(key.id)
                && edge.object == RelationEndpoint::Entity(target.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1);
    for id in [key.provenance, edges[0].provenance] {
        let provenance = document.provenance.iter().find(|row| row.id == id).unwrap();
        assert_eq!(provenance.rule.as_deref(), Some(KEY_RULE));
        assert!(
            provenance
                .derivation_parents
                .contains(&FactRef::Fact(envelope.id))
        );
        assert!(
            provenance
                .derivation_parents
                .contains(&FactRef::Fact(module.id))
        );
        assert!(
            provenance
                .derivation_parents
                .contains(&FactRef::Entity(written.id))
        );
        assert!(
            provenance
                .derivation_parents
                .contains(&FactRef::Entity(target.id))
        );
    }
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == KEY_GAP && &gap.source == property)
    );
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
    proof
}

#[test]
fn imported_compiler_key_survives_durable_noop_and_reopen_without_replacing_the_field() {
    let directory = key_fixture();
    let state = temporary();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let initial = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(initial).unwrap();
    let original_field = field(snapshot.document()).clone();
    let original_contains = neutral_contains(snapshot.document(), original_field.id);
    assert_eq!(original_contains.len(), 1);
    drop(snapshot);
    let provider = Arc::new(KeyProvider::new(KeyMode::Complete));
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_key_selected(snapshot.document());
    let current_field = field(snapshot.document());
    assert_eq!(current_field.id, original_field.id);
    assert_eq!(current_field.kind, original_field.kind);
    assert_eq!(current_field.canonical_name, original_field.canonical_name);
    assert_eq!(current_field.qualified_name, original_field.qualified_name);
    assert_eq!(current_field.flags, original_field.flags);
    assert_eq!(
        current_field.evidence.source.as_ref().unwrap().span(),
        original_field.evidence.source.as_ref().unwrap().span()
    );
    assert_eq!(
        neutral_contains(snapshot.document(), current_field.id),
        original_contains
    );
    let expected = packets(snapshot.document());
    {
        let exchanges = provider.exchanges.lock().unwrap();
        assert_eq!(expected["request"], exchanges[0].0);
        assert_eq!(expected["response"], exchanges[0].1);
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
    assert_key_selected(snapshot.document());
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
fn imported_compiler_key_requires_an_observation_from_every_applicable_profile() {
    let directory = key_fixture();
    let cancellation = Cancellation::new();
    for mode in [KeyMode::Legacy, KeyMode::Empty, KeyMode::MissingSecond] {
        let mut service = FirstSliceService::new(4).unwrap();
        let provider = Arc::new(KeyProvider::new(mode));
        service
            .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
            .unwrap();
        let generation = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        assert_key_unqualified(snapshot.document());
        assert_eq!(packets(snapshot.document()).len(), 2);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn imported_compiler_key_target_annotation_edit_reopens_only_the_key_gap() {
    let directory = key_fixture();
    let cancellation = Cancellation::new();
    let provider = Arc::new(KeyProvider::new(KeyMode::Complete));
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let first = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(first).unwrap();
    assert_key_selected(snapshot.document());
    drop(snapshot);
    fs::write(
        directory.path().join("peer.ts"),
        PEER.replace("unique symbol", "symbol"),
    )
    .unwrap();
    let changed = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    assert_ne!(changed, first);
    let snapshot = service.loaded_generation_snapshot(changed).unwrap();
    assert_key_unqualified(snapshot.document());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    drop(snapshot);
    fs::write(directory.path().join("peer.ts"), PEER).unwrap();
    let repaired = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(repaired).unwrap();
    assert_key_selected(snapshot.document());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 3);
}

#[test]
fn imported_compiler_key_maps_utf16_main_and_target_to_exact_source_reads() {
    let directory = key_fixture();
    let utf16 = |text: &str| {
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    };
    let main_bytes = utf16(MAIN);
    let peer_bytes = utf16(PEER);
    fs::write(directory.path().join("main.ts"), &main_bytes).unwrap();
    fs::write(directory.path().join("peer.ts"), &peer_bytes).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(
            Some(Arc::new(KeyProvider::new(KeyMode::Complete))),
            &cancellation,
        )
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let proof = assert_key_selected(snapshot.document());
    let property = field(snapshot.document()).evidence.source.clone().unwrap();
    let expected_range = |text: &str, authored: &str| {
        let start = text.find(authored).unwrap();
        let physical_start = 2 + text[..start].encode_utf16().count() * 2;
        (
            physical_start,
            physical_start + authored.encode_utf16().count() * 2,
        )
    };
    for (span, text, authored) in [
        (property.span(), MAIN, "[LocalKey]?: true"),
        (proof.key_use, MAIN, "LocalKey"),
        (proof.declaration.span(), PEER, "RemoteKey: unique symbol"),
        (proof.unique_symbol_annotation.span(), PEER, "unique symbol"),
    ] {
        let expected = if span == proof.key_use {
            let (bracket_start, _) = expected_range(MAIN, "[LocalKey]");
            (
                bracket_start + 2,
                bracket_start + 2 + "LocalKey".encode_utf16().count() * 2,
            )
        } else {
            expected_range(text, authored)
        };
        assert_eq!(
            (span.start_byte(), span.end_byte()),
            (
                u64::try_from(expected.0).unwrap(),
                u64::try_from(expected.1).unwrap()
            )
        );
    }
    let declaration = proof.declaration;
    drop(snapshot);
    let read = service
        .source_read_with_options_and_budget(
            generation,
            vec![property.clone(), declaration.clone()],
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
    assert_eq!(
        read.data.chunks[0].bytes,
        main_bytes[usize::try_from(property.span().start_byte()).unwrap()
            ..usize::try_from(property.span().end_byte()).unwrap()]
    );
    assert_eq!(
        read.data.chunks[1].bytes,
        peer_bytes[usize::try_from(declaration.span().start_byte()).unwrap()
            ..usize::try_from(declaration.span().end_byte()).unwrap()]
    );
}

#[test]
fn imported_compiler_key_optional_quota_preserves_module_proof_and_key_gap() {
    let directory = key_fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(
            Some(Arc::new(KeyProvider::new(KeyMode::Complete))),
            &cancellation,
        )
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_key_selected(snapshot.document());
    let exact =
        rootlight_ir::IrDocumentUsage::measure(snapshot.document(), service.analysis_limits.ir())
            .unwrap()
            .total_extension_bytes();
    drop(snapshot);
    for (budget, accepted) in [(exact, true), (exact - 1, false)] {
        let mut service = FirstSliceService::new(4).unwrap();
        let current = &service.analysis_limits;
        let mut ir = current.ir().clone();
        ir.max_total_extension_bytes = budget;
        let mut limits = AnalysisLimits::new(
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
            limits = limits.with_project_limits(project);
        }
        service.analysis_limits = limits;
        service
            .configure_typescript_program_provider(
                Some(Arc::new(KeyProvider::new(KeyMode::Complete))),
                &cancellation,
            )
            .unwrap();
        let generation = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        if accepted {
            assert_key_selected(snapshot.document());
        } else {
            assert_key_unqualified(snapshot.document());
        }
        assert_eq!(packets(snapshot.document()).len(), 2);
        assert!(
            rootlight_ir::IrDocumentUsage::measure(
                snapshot.document(),
                service.analysis_limits.ir()
            )
            .unwrap()
            .total_extension_bytes()
                <= budget
        );
    }
}
