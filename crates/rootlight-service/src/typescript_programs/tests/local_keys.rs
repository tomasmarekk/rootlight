//! Local-key service controls join compiler observations to real native indexing.
//! Sorted semantic multisets preserve duplicate facts across proof publication;
//! deterministic captures exercise authority boundaries without executing sources.

use super::*;
use rootlight_ids::GenerationId;
use rootlight_ir::{
    EntityRecord, TypeScriptCompilerLocalKey, decode_typescript_compiler_local_key_envelope,
};

const MAIN: &str = "// λ😀\nexport function build() {\n  const outer = Symbol();\n  const captured = () => ({ [outer]: 1 });\n  function left() { const key = Symbol('left'); return { [key]: 2 }; }\n  function right() { const key = Symbol('right'); return { [key]: 3 }; }\n  return { captured, left, right };\n}\n";
const SHADOW: &str =
    "export function shadow(Symbol: () => symbol) { const key = Symbol(); return { [key]: 1 }; }\n";
const RECEIVER: &str = "interface SymbolConstructor {}\ndeclare var Symbol: SymbolConstructor;\n";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";
const DEFINITION: &str = "typescript.source_object_computed_field.definition";
const NAMESPACE: &str = rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE;
const LOCAL_RULE: &str = "typescript-compiler-local-key-v1.host-selected-programs";

#[derive(Clone, Copy)]
enum LocalMode {
    Complete,
    Legacy,
    Empty,
    MissingSecond,
    Disagree,
    BadHash,
    BadSpan,
    Shadow,
    Cancel,
}

struct LocalProvider {
    template: TypeScriptProgramRequest,
    mode: LocalMode,
    calls: AtomicUsize,
    exchanges: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
}

fn interval(text: &str, part: &str) -> serde_json::Value {
    let start = text.find(part).unwrap();
    json!({"start":start,"end":start+part.len()})
}

impl LocalProvider {
    fn new(mode: LocalMode) -> Self {
        let options = json!({"noEmit":true,"lib":["es2015.symbol"]});
        let mut profiles =
            vec![json!({"id":"root","config_path":"tsconfig.json","options_overrides":options})];
        if matches!(mode, LocalMode::MissingSecond | LocalMode::Disagree) {
            profiles.push(
                json!({"id":"second","config_path":"tsconfig.json","options_overrides":options}),
            );
        }
        let libraries = ["lib/lib.es2015.symbol.d.ts", "lib/lib.alternate.d.ts"].map(|path|
            json!({"path":path,"text":RECEIVER,"content_hash":content_hash(RECEIVER.as_bytes()).to_string()}));
        Self {
            template: serde_json::from_value(json!({
                "schema":"rootlight.typescript_program_request/1","request_id":"local-key-template",
                "compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},
                "profiles":profiles,"sources":[],"libraries":libraries,
                "limits":{"max_lookups":128,"max_output_bytes":65536,"max_program_files":16,"max_programs":2}
            })).unwrap(),
            mode, calls: AtomicUsize::new(0), exchanges: Mutex::new(Vec::new()),
        }
    }
}

fn observations(text: &str, receiver_path: &str) -> Vec<serde_json::Value> {
    let receiver_declaration = interval(RECEIVER, "Symbol: SymbolConstructor");
    let receiver_start = receiver_declaration["start"].as_u64().unwrap();
    [
        ("outer", "outer = Symbol()", "[outer]: 1", "Symbol()"),
        ("key", "key = Symbol('left')", "[key]: 2", "Symbol('left')"),
        (
            "key",
            "key = Symbol('right')",
            "[key]: 3",
            "Symbol('right')",
        ),
    ]
    .map(|(name, declaration, property, initializer)| {
        let declaration = interval(text, declaration);
        let start = declaration["start"].as_u64().unwrap();
        let property = interval(text, property);
        let property_start = property["start"].as_u64().unwrap();
        let initializer = interval(text, initializer);
        let call_start = initializer["start"].as_u64().unwrap();
        let length = u64::try_from(name.len()).unwrap();
        json!({"source":"/__rootlight_project__/main.ts","property":property,
            "bracketed_name":{"start":property_start,"end":property_start+length+2},
            "key_use":{"start":property_start+1,"end":property_start+length+1},"name":name,
            "declaration":declaration,"declaration_name":{"start":start,"end":start+length},
            "initializer":initializer,"callee":{"start":call_start,"end":call_start+6},
            "receiver_target":{"path":receiver_path,"declaration":receiver_declaration,
                "name":{"start":receiver_start,"end":receiver_start+6},
                "annotation":{"start":receiver_start+8,"end":receiver_start+25}}
        })
    })
    .into_iter()
    .collect()
}

impl FirstSliceTypeScriptProgramProvider for LocalProvider {
    fn identity(&self) -> ContentHash {
        content_hash(b"deterministic-local-key-provider")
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
        if matches!(self.mode, LocalMode::Cancel) {
            cancellation.cancel(CancellationReason::ClientRequest);
            return Err(cancellation.check().unwrap_err().into());
        }
        let source = |path: &str| {
            request
                .sources
                .iter()
                .find(|source| source.path == path)
                .unwrap()
        };
        let mut programs = Vec::new();
        let mut lookups = Vec::new();
        for (index, profile) in request.profiles.iter().enumerate() {
            let start = lookups.len();
            lookups.push(
                json!({"operation":"read_file","path":"/__rootlight_project__/tsconfig.json",
                "outcome":"present","content_hash":source("tsconfig.json").content_hash}),
            );
            let configuration_end = lookups.len();
            lookups.push(
                json!({"operation":"read_file","path":"/__rootlight_project__/main.ts",
                "outcome":"present","content_hash":source("main.ts").content_hash}),
            );
            let library = if index == 1 && matches!(self.mode, LocalMode::Disagree) {
                "lib/lib.alternate.d.ts"
            } else {
                "lib/lib.es2015.symbol.d.ts"
            };
            let library = request
                .libraries
                .iter()
                .find(|item| item.path == library)
                .unwrap();
            let library_path = format!("/__rootlight_tool__/{}", library.path);
            lookups.push(json!({"operation":"read_file","path":library_path,
                "outcome":"present","content_hash":library.content_hash}));
            let mut members = vec![
                json!({"path":"/__rootlight_project__/main.ts","origin":"project",
                    "file_id":source("main.ts").file_id,"content_hash":source("main.ts").content_hash}),
                json!({"path":library_path,"origin":"compiler_library","content_hash":library.content_hash}),
            ];
            if matches!(self.mode, LocalMode::BadHash) {
                members[1]["content_hash"] = json!("forged-library-hash");
            }
            let empty = matches!(self.mode, LocalMode::Empty | LocalMode::Shadow)
                || index == 1 && matches!(self.mode, LocalMode::MissingSecond);
            let mut rows = if empty {
                Vec::new()
            } else {
                observations(&source("main.ts").text, &library_path)
            };
            if matches!(self.mode, LocalMode::BadSpan) {
                let end = rows[0]["receiver_target"]["annotation"]["end"]
                    .as_u64()
                    .unwrap();
                rows[0]["receiver_target"]["annotation"]["end"] = json!(end - 1);
            }
            let mut program = json!({"id":profile.id,"config_path":profile.config_path,
                "effective_options":profile.options_overrides,"root_files":["/__rootlight_project__/main.ts"],
                "source_files":members,"imports":[],"diagnostics":[],"lookup_start":start,"lookup_end":lookups.len(),
                "configuration_lookup_end":configuration_end,"configuration_diagnostics":[]});
            if !matches!(self.mode, LocalMode::Legacy) {
                program["local_keys"] = json!(rows);
            }
            programs.push(program);
        }
        let response = serde_json::to_vec(&json!({"schema":"rootlight.typescript_program_result/1",
            "request_id":request.request_id,"compiler_version":request.compiler.version,"bundle_digest":request.compiler.bundle_digest,
            "programs":programs,"lookups":lookups,"scope":"compiler_program_only"})).unwrap();
        if !matches!(self.mode, LocalMode::BadHash | LocalMode::BadSpan) {
            decode_typescript_program_result(request, &response, cancellation).unwrap();
        }
        self.exchanges
            .lock()
            .unwrap()
            .push((request.encode(cancellation).unwrap(), response.clone()));
        Ok(response)
    }
}

fn fixture() -> TempDir {
    let directory = temporary();
    fs::write(directory.path().join("main.ts"), MAIN).unwrap();
    fs::write(directory.path().join("tsconfig.json"),
        "{\"compilerOptions\":{\"noEmit\":true,\"lib\":[\"es2015.symbol\"]},\"files\":[\"main.ts\"]}\n").unwrap();
    directory
}

fn computed_fields(document: &NormalizedIrDocument) -> Vec<&EntityRecord> {
    document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == DEFINITION)
        .map(|site| {
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("own Definition must resolve")
            };
            let field = document
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(field.kind, EntityKind::Field);
            assert_eq!(field.flags, [rootlight_ir::EntityFlag::Synthetic]);
            assert_eq!(field.canonical_name, "<computed-property>");
            assert_eq!(field.evidence.source, site.evidence.source);
            field
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct NativeGraph {
    entities: Vec<String>,
    sites: Vec<String>,
    other_targets: Vec<String>,
}

fn native_graph(document: &NormalizedIrDocument) -> NativeGraph {
    let brackets = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == DEFINITION)
        .map(|site| site.source.span())
        .collect::<Vec<_>>();
    let mut graph = NativeGraph {
        entities: Vec::new(),
        sites: Vec::new(),
        other_targets: Vec::new(),
    };
    for entity in &document.entities {
        graph.entities.push(
            serde_json::to_string(&(
                entity.id,
                entity.kind,
                &entity.canonical_name,
                &entity.display_name,
                &entity.qualified_name,
                entity.container,
                &entity.flags,
                entity
                    .evidence
                    .source
                    .as_ref()
                    .map(|source| (source.span(), source.content_hash())),
            ))
            .unwrap(),
        );
    }
    for site in &document.occurrences {
        let physical = serde_json::to_string(&(
            site.role,
            &site.syntax_kind,
            site.source.span(),
            site.syntactic_text_hash,
            site.enclosing,
        ))
        .unwrap();
        let key = site.role == OccurrenceRole::Reference
            && brackets.iter().any(|bracket| {
                bracket.file() == site.source.span().file()
                    && bracket.start_byte() < site.source.span().start_byte()
                    && site.source.span().end_byte() < bracket.end_byte()
            });
        if !key {
            graph
                .other_targets
                .push(serde_json::to_string(&(&physical, &site.target)).unwrap());
        }
        graph.sites.push(physical);
    }
    graph.entities.sort_unstable();
    graph.sites.sort_unstable();
    graph.other_targets.sort_unstable();
    graph
}

fn assert_selected(
    document: &NormalizedIrDocument,
    field_count: usize,
    proof_count: usize,
) -> Vec<TypeScriptCompilerLocalKey> {
    let fields = computed_fields(document);
    assert_eq!(fields.len(), field_count);
    let proofs = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == NAMESPACE)
        .map(|envelope| {
            let proof = decode_typescript_compiler_local_key_envelope(envelope).unwrap();
            let field = fields.iter().find(|field| field.id == proof.field).unwrap();
            let target = document
                .entities
                .iter()
                .find(|entity| entity.id == proof.target)
                .unwrap();
            assert_eq!(target.kind, EntityKind::Variable);
            assert_eq!(target.canonical_name, proof.name);
            assert!(!target.flags.contains(&rootlight_ir::EntityFlag::Synthetic));
            assert_eq!(envelope.evidence.source, field.evidence.source);
            let definitions = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.target == OccurrenceTarget::Resolved { symbol: target.id }
                })
                .collect::<Vec<_>>();
            assert_eq!(definitions.len(), 1);
            assert_eq!(definitions[0].source, proof.declaration_name);
            assert_eq!(definitions[0].evidence.source, target.evidence.source);
            let references = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference && site.source.span() == proof.key_use
                })
                .collect::<Vec<_>>();
            assert_eq!(references.len(), 1);
            let reference = references[0];
            assert_eq!(
                reference.target,
                OccurrenceTarget::Resolved { symbol: target.id }
            );
            assert_eq!(reference.syntax_kind, "typescript.identifier.reference");
            assert_eq!(
                reference.syntactic_text_hash,
                content_hash(proof.name.as_bytes())
            );
            let rule = document
                .provenance
                .iter()
                .find(|record| record.id == reference.provenance)
                .unwrap();
            assert_eq!(rule.rule.as_deref(), Some(LOCAL_RULE));
            assert!(
                document
                    .relations
                    .iter()
                    .filter(|edge| edge.provenance == rule.id)
                    .all(|edge| edge.predicate == RelationPredicate::RefersTo)
            );
            let edges = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::RefersTo
                        && edge.subject == RelationEndpoint::Occurrence(reference.id)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].object, RelationEndpoint::Entity(target.id));
            assert_eq!(edges[0].provenance, reference.provenance);
            let compiler = document
                .provenance
                .iter()
                .find(|record| record.id == envelope.provenance)
                .unwrap();
            assert_eq!(compiler.producer_kind, ProducerKind::Compiler);
            assert_eq!(compiler.producer.name(), "rootlight-typescript-program");
            assert_eq!(proof.context, compiler.build_context.digest());
            assert_eq!(proof.bundle, compiler.binary_digest);
            assert_eq!(
                proof.inventory,
                rootlight_ir::typescript_compiler_module_inventory(&document.files, || true)
                    .unwrap()
            );
            assert!(
                envelope
                    .evidence
                    .derivation
                    .contains(&FactRef::Fact(compiler.id))
            );
            for capture in document
                .extensions
                .iter()
                .filter(|item| item.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
            {
                assert!(
                    envelope
                        .evidence
                        .derivation
                        .contains(&FactRef::Fact(capture.id))
                );
            }
            for span in [
                &proof.receiver_declaration,
                &proof.receiver_name,
                &proof.receiver_type,
            ] {
                assert_eq!(span.content_hash, content_hash(RECEIVER.as_bytes()));
                assert!(
                    RECEIVER
                        .get(
                            usize::try_from(span.start).unwrap()
                                ..usize::try_from(span.end).unwrap()
                        )
                        .is_some()
                );
            }
            assert!(
                !document
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.detail == KEY_GAP
                        && gap.source == *field.evidence.source.as_ref().unwrap())
            );
            proof
        })
        .collect::<Vec<_>>();
    assert_eq!(proofs.len(), proof_count);
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == KEY_GAP)
            .count(),
        field_count - proof_count
    );
    assert_eq!(
        document.files.len(),
        2,
        "library witnesses never become repository files"
    );
    proofs
}

fn index(
    service: &mut FirstSliceService,
    directory: &TempDir,
    mode: LocalMode,
    cancellation: &Cancellation,
) -> (GenerationId, Arc<LocalProvider>) {
    let provider = Arc::new(LocalProvider::new(mode));
    service
        .configure_typescript_program_provider(Some(provider.clone()), cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), cancellation)
        .unwrap()
        .generation;
    (generation, provider)
}

#[test]
fn compiler_local_keys_preserve_native_scopes_and_packets_through_durable_noop_reopen() {
    let directory = fixture();
    let state = temporary();
    let cancellation = Cancellation::new();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let baseline = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_selected(snapshot.document(), 3, 0);
    let native = native_graph(snapshot.document());
    drop(snapshot);
    let (generation, provider) =
        index(&mut service, &directory, LocalMode::Complete, &cancellation);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let proofs = assert_selected(snapshot.document(), 3, 3);
    assert_eq!(native_graph(snapshot.document()), native);
    let repeated = proofs
        .iter()
        .filter(|proof| proof.name == "key")
        .collect::<Vec<_>>();
    assert_eq!(repeated.len(), 2);
    assert_ne!(repeated[0].target, repeated[1].target);
    let outer = proofs.iter().find(|proof| proof.name == "outer").unwrap();
    let reference = snapshot
        .document()
        .occurrences
        .iter()
        .find(|site| site.source.span() == outer.key_use)
        .unwrap();
    let target = snapshot
        .document()
        .entities
        .iter()
        .find(|entity| entity.id == outer.target)
        .unwrap();
    assert_ne!(
        reference.enclosing,
        Some(target.id),
        "captured read keeps its actual outer lexical context"
    );
    let retained = packets(snapshot.document());
    let exchanges = provider.exchanges.lock().unwrap();
    assert_eq!(retained["request"], exchanges[0].0);
    assert_eq!(retained["response"], exchanges[0].1);
    drop(exchanges);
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
    assert_selected(snapshot.document(), 3, 3);
    assert_eq!(native_graph(snapshot.document()), native);
    assert_eq!(packets(snapshot.document()), retained);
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
fn compiler_local_keys_rebind_prefix_edits_restore_and_exact_source_reads() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let (first, provider) = index(&mut service, &directory, LocalMode::Complete, &cancellation);
    let initial = service.loaded_generation_snapshot(first).unwrap();
    let mut identities = assert_selected(initial.document(), 3, 3)
        .into_iter()
        .map(|proof| (proof.field, proof.target))
        .collect::<Vec<_>>();
    identities.sort_unstable();
    drop(initial);
    for (step, text) in [
        MAIN.to_owned(),
        format!("// prefix\n{MAIN}"),
        MAIN.to_owned(),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(directory.path().join("main.ts"), &text).unwrap();
        let generation = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        if step == 0 {
            assert_eq!(generation, first);
        }
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let proofs = assert_selected(snapshot.document(), 3, 3);
        let mut current = proofs
            .iter()
            .map(|proof| (proof.field, proof.target))
            .collect::<Vec<_>>();
        current.sort_unstable();
        assert_eq!(current, identities);
        let sources = proofs
            .iter()
            .flat_map(|proof| {
                [
                    proof.declaration.clone(),
                    proof.initializer.clone(),
                    proof.callee.clone(),
                ]
            })
            .collect::<Vec<_>>();
        let expected = sources
            .iter()
            .map(|source| {
                assert_eq!(source.generation(), generation);
                text.as_bytes()[usize::try_from(source.span().start_byte()).unwrap()
                    ..usize::try_from(source.span().end_byte()).unwrap()]
                    .to_vec()
            })
            .collect::<Vec<_>>();
        drop(snapshot);
        let reads = service
            .source_read_with_options_and_budget(
                generation,
                sources,
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0)
                    .with_encoding(SourceEncoding::Bytes),
                FirstSliceBudget::default(),
                &cancellation,
            )
            .unwrap();
        assert!(reads.data.execution.is_complete());
        assert_eq!(
            reads
                .data
                .chunks
                .iter()
                .map(|chunk| chunk.bytes.clone())
                .collect::<Vec<_>>(),
            expected
        );
    }
    assert_eq!(provider.calls.load(Ordering::SeqCst), 3);
}

#[test]
fn compiler_local_keys_require_all_applicable_profiles_and_new_observations() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    for mode in [
        LocalMode::Legacy,
        LocalMode::Empty,
        LocalMode::MissingSecond,
        LocalMode::Disagree,
    ] {
        let mut service = FirstSliceService::new(4).unwrap();
        let (generation, provider) = index(&mut service, &directory, mode, &cancellation);
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        assert_selected(snapshot.document(), 3, 0);
        assert_eq!(packets(snapshot.document()).len(), 2);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn compiler_local_keys_refuse_tampered_library_capture_without_publishing() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    for mode in [LocalMode::BadHash, LocalMode::BadSpan] {
        let mut service = FirstSliceService::new(4).unwrap();
        let baseline = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        let provider = Arc::new(LocalProvider::new(mode));
        service
            .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
            .unwrap();
        assert!(matches!(
            service.index_repository(directory.path(), &cancellation),
            Err(FirstSliceError::Adapter)
        ));
        assert_eq!(service.active_generation(), Some(baseline));
        let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
        assert_selected(snapshot.document(), 3, 0);
        assert!(packets(snapshot.document()).is_empty());
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn compiler_local_keys_keep_shadow_gaps_and_cancel_only_after_changed_input_reaches_capture() {
    let directory = fixture();
    fs::write(directory.path().join("main.ts"), SHADOW).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let (baseline, _) = index(&mut service, &directory, LocalMode::Shadow, &cancellation);
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_selected(snapshot.document(), 1, 0);
    let native = native_graph(snapshot.document());
    drop(snapshot);
    let provider = Arc::new(LocalProvider::new(LocalMode::Cancel));
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    fs::write(
        directory.path().join("main.ts"),
        format!("// changed source\n{SHADOW}"),
    )
    .unwrap();
    let cancelled = Cancellation::new();
    assert!(matches!(
        service.index_repository(directory.path(), &cancelled),
        Err(FirstSliceError::Cancelled(
            CancellationReason::ClientRequest
        ))
    ));
    assert_eq!(cancelled.reason(), Some(CancellationReason::ClientRequest));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(service.active_generation(), Some(baseline));
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_selected(snapshot.document(), 1, 0);
    assert_eq!(native_graph(snapshot.document()), native);
}
