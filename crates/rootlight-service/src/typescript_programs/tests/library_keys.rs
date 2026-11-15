//! Library-key lifecycle controls use a deterministic compiler provider.
//! Library witnesses stay outside repository identity; native object Fields and
//! expression References survive while exact selected-program proof clears gaps.

use super::*;
use rootlight_ids::GenerationId;
use rootlight_ir::{
    EntityKind, EntityRecord, OccurrenceTarget, RelationEndpoint, TypeScriptCompilerLibraryKey,
    decode_typescript_compiler_library_key_envelope,
};

const MAIN: &str = "// λ😀\nexport const object = {[Symbol.iterator]: 1};\n";
const RECEIVER: &str = "interface SymbolConstructor {}\ndeclare var Symbol: SymbolConstructor;\n";
const MEMBER: &str = "interface SymbolConstructor { readonly iterator: unique symbol; }\n";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";
const DEFINITION: &str = "typescript.source_object_computed_field.definition";
const NAMESPACE: &str = rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE;
const LIBRARY_RULE: &str = "typescript-compiler-library-key-v1.host-selected-programs";

#[derive(Clone, Copy)]
enum LibraryMode {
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

struct LibraryProvider {
    template: TypeScriptProgramRequest,
    mode: LibraryMode,
    calls: AtomicUsize,
    exchanges: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
}

fn interval(text: &str, part: &str) -> serde_json::Value {
    let start = text.find(part).unwrap();
    json!({"start":start,"end":start+part.len()})
}

impl LibraryProvider {
    fn new(mode: LibraryMode) -> Self {
        let options = json!({"noEmit":true,"lib":["es2015.symbol","es2015.iterable"]});
        let mut profiles =
            vec![json!({"id":"root","config_path":"tsconfig.json","options_overrides":options})];
        if matches!(mode, LibraryMode::MissingSecond | LibraryMode::Disagree) {
            profiles.push(
                json!({"id":"second","config_path":"tsconfig.json","options_overrides":options}),
            );
        }
        let libraries = [
            ("lib/lib.es2015.symbol.d.ts", RECEIVER),
            ("lib/lib.es2015.iterable.d.ts", MEMBER),
            ("lib/lib.alternate.d.ts", MEMBER),
        ].map(|(path,text)| json!({"path":path,"text":text,"content_hash":content_hash(text.as_bytes()).to_string()}));
        Self {
            template: serde_json::from_value(json!({
                "schema":"rootlight.typescript_program_request/1","request_id":"library-key-template",
                "compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},
                "profiles":profiles,"sources":[],"libraries":libraries,
                "limits":{"max_lookups":128,"max_output_bytes":65536,"max_program_files":16,"max_programs":2}
            })).unwrap(),
            mode,
            calls: AtomicUsize::new(0),
            exchanges: Mutex::new(Vec::new()),
        }
    }
}

impl FirstSliceTypeScriptProgramProvider for LibraryProvider {
    fn identity(&self) -> ContentHash {
        content_hash(b"deterministic-library-key-provider")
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
        if matches!(self.mode, LibraryMode::Cancel) {
            cancellation.cancel(CancellationReason::ClientRequest);
            return Err(cancellation.check().unwrap_err().into());
        }
        let source = |path: &str| request.sources.iter().find(|s| s.path == path).unwrap();
        let main = &source("main.ts").text;
        let receiver_declaration = interval(RECEIVER, "Symbol: SymbolConstructor");
        let receiver_start = receiver_declaration["start"].as_u64().unwrap();
        let row = json!({
            "source":"/__rootlight_project__/main.ts","property":interval(main,"[Symbol.iterator]: 1"),
            "bracketed_name":interval(main,"[Symbol.iterator]"),"receiver":interval(main,"Symbol"),
            "member":interval(main,"iterator"),"name":"iterator",
            "receiver_target":{"path":"/__rootlight_tool__/lib/lib.es2015.symbol.d.ts",
                "declaration":receiver_declaration,"name":{"start":receiver_start,"end":receiver_start+6},
                "annotation":{"start":receiver_start+8,"end":receiver_start+25}},
            "target":{"path":"/__rootlight_tool__/lib/lib.es2015.iterable.d.ts",
                "declaration":interval(MEMBER,"readonly iterator: unique symbol"),
                "name":interval(MEMBER,"iterator"),"annotation":interval(MEMBER,"unique symbol")}
        });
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
            let mut members = vec![
                json!({"path":"/__rootlight_project__/main.ts","origin":"project",
                "file_id":source("main.ts").file_id,"content_hash":source("main.ts").content_hash}),
            ];
            let alternate = index == 1 && matches!(self.mode, LibraryMode::Disagree);
            for library in &request.libraries {
                if library.path == "lib/lib.alternate.d.ts" && !alternate
                    || library.path == "lib/lib.es2015.iterable.d.ts" && alternate
                {
                    continue;
                }
                let path = format!("/__rootlight_tool__/{}", library.path);
                lookups.push(json!({"operation":"read_file","path":path,"outcome":"present","content_hash":library.content_hash}));
                members.push(json!({"path":path,"origin":"compiler_library","content_hash":library.content_hash}));
            }
            if matches!(self.mode, LibraryMode::BadHash) {
                members[1]["content_hash"] = json!("forged-library-hash");
            }
            let mut observed = row.clone();
            if alternate {
                observed["target"]["path"] = json!("/__rootlight_tool__/lib/lib.alternate.d.ts");
            }
            if matches!(self.mode, LibraryMode::BadSpan) {
                let end = observed["target"]["annotation"]["end"].as_u64().unwrap();
                observed["target"]["annotation"]["end"] = json!(end - 1);
            }
            let empty = matches!(self.mode, LibraryMode::Empty | LibraryMode::Shadow)
                || index == 1 && matches!(self.mode, LibraryMode::MissingSecond);
            let mut program = json!({"id":profile.id,"config_path":profile.config_path,
                "effective_options":profile.options_overrides,"root_files":["/__rootlight_project__/main.ts"],
                "source_files":members,"imports":[],"diagnostics":[],"lookup_start":start,"lookup_end":lookups.len(),
                "configuration_lookup_end":configuration_end,"configuration_diagnostics":[]});
            if !matches!(self.mode, LibraryMode::Legacy) {
                program["library_keys"] = if empty { json!([]) } else { json!([observed]) };
            }
            programs.push(program);
        }
        let response = serde_json::to_vec(&json!({"schema":"rootlight.typescript_program_result/1",
            "request_id":request.request_id,"compiler_version":request.compiler.version,"bundle_digest":request.compiler.bundle_digest,
            "programs":programs,"lookups":lookups,"scope":"compiler_program_only"})).unwrap();
        if !matches!(self.mode, LibraryMode::BadHash | LibraryMode::BadSpan) {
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
        "{\"compilerOptions\":{\"noEmit\":true,\"lib\":[\"es2015.symbol\",\"es2015.iterable\"]},\"files\":[\"main.ts\"]}\n").unwrap();
    directory
}

fn field(document: &NormalizedIrDocument) -> &EntityRecord {
    let definitions = document
        .occurrences
        .iter()
        .filter(|o| o.syntax_kind == DEFINITION)
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1);
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("computed own Definition must resolve")
    };
    let field = document.entities.iter().find(|e| e.id == symbol).unwrap();
    assert_eq!(field.kind, EntityKind::Field);
    assert_eq!(field.flags, [rootlight_ir::EntityFlag::Synthetic]);
    assert_eq!(field.canonical_name, "<computed-property>");
    assert_eq!(field.display_name, "[Symbol.iterator]");
    assert_eq!(definitions[0].evidence.source, field.evidence.source);
    field
}

fn references(document: &NormalizedIrDocument) -> Vec<String> {
    let mut references = document
        .occurrences
        .iter()
        .filter(|o| o.role != OccurrenceRole::Definition)
        .map(|o| {
            serde_json::to_string(&(
                o.role,
                &o.syntax_kind,
                o.source.span(),
                o.syntactic_text_hash,
                o.enclosing,
                &o.target,
            ))
            .unwrap()
        })
        .collect::<Vec<_>>();
    references.sort_unstable();
    references
}

fn assert_selected(
    document: &NormalizedIrDocument,
    count: usize,
) -> Vec<TypeScriptCompilerLibraryKey> {
    assert_selected_with_runtime(document, count, false)
}

fn assert_selected_with_runtime(
    document: &NormalizedIrDocument,
    count: usize,
    runtime_supported: bool,
) -> Vec<TypeScriptCompilerLibraryKey> {
    let written = field(document);
    let full = written.evidence.source.as_ref().unwrap();
    let proofs = document
        .extensions
        .iter()
        .filter(|e| e.namespace == NAMESPACE)
        .map(|envelope| {
            let proof = decode_typescript_compiler_library_key_envelope(envelope).unwrap();
            assert_eq!(proof.field, written.id);
            assert_eq!(proof.name, "iterator");
            assert_eq!(envelope.evidence.source.as_ref(), Some(full));
            let compiler = document
                .provenance
                .iter()
                .find(|p| p.id == envelope.provenance)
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
                .filter(|e| e.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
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
                &proof.declaration,
                &proof.declaration_name,
                &proof.unique_symbol_annotation,
            ] {
                let text = if span.path.ends_with("lib.es2015.symbol.d.ts") {
                    RECEIVER
                } else {
                    MEMBER
                };
                assert_eq!(span.content_hash, content_hash(text.as_bytes()));
                assert!(
                    text.get(
                        usize::try_from(span.start).unwrap()..usize::try_from(span.end).unwrap()
                    )
                    .is_some()
                );
            }
            proof
        })
        .collect::<Vec<_>>();
    assert_eq!(proofs.len(), count);
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|g| g.detail == KEY_GAP && g.source == *full)
            .count(),
        usize::from(count == 0 && !runtime_supported)
    );
    assert_eq!(
        document.files.len(),
        2,
        "compiler libraries must not become repository files"
    );
    for entity in &document.entities {
        if let Some(source) = &entity.evidence.source {
            assert!(document.files.iter().any(|f| f.id == source.span().file()));
        }
    }
    assert!(!document.relations.iter().any(|r| matches!(
        r.predicate,
        RelationPredicate::Calls | RelationPredicate::Imports
    )));
    for edge in &document.relations {
        if edge.predicate == RelationPredicate::RefersTo {
            let provenance = document
                .provenance
                .iter()
                .find(|p| p.id == edge.provenance)
                .unwrap();
            assert_ne!(provenance.rule.as_deref(), Some(LIBRARY_RULE));
        }
    }
    proofs
}

fn assert_shadowed_runtime(document: &NormalizedIrDocument) {
    assert_selected_with_runtime(document, 0, true);
    let written = field(document);
    let expressions = document
        .extensions
        .iter()
        .filter(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
                && envelope.evidence.source == written.evidence.source
        })
        .collect::<Vec<_>>();
    assert_eq!(expressions.len(), 1);
    assert_eq!(expressions[0].version, "2");
    let expression =
        rootlight_ir::decode_typescript_object_key_expression_envelope(expressions[0]).unwrap();
    let rootlight_ir::TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
        parameter,
        receiver,
        member_name,
    } = expression.value
    else {
        panic!(
            "the shadowing Parameter is an understood runtime input, not the global Symbol constructor"
        )
    };
    let parameter = document
        .entities
        .iter()
        .find(|entity| entity.id == parameter)
        .unwrap();
    assert_eq!(parameter.kind, EntityKind::Parameter);
    assert_eq!(parameter.canonical_name, "Symbol");
    let Some(rootlight_ir::ContainerRef::Entity(function)) = parameter.container else {
        panic!("a runtime receiver Parameter retains its actual Function")
    };
    let reads = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference && site.source.span() == receiver)
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].enclosing, Some(function));
    assert_eq!(reads[0].confidence.get(), 900);
    assert_eq!(
        reads[0].target,
        OccurrenceTarget::Resolved {
            symbol: parameter.id
        }
    );
    let edges = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(reads[0].id)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].object, RelationEndpoint::Entity(parameter.id));
    let members = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference && site.source.span() == member_name)
        .collect::<Vec<_>>();
    assert_eq!(members.len(), 1);
    assert!(matches!(
        members[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert_eq!(written.canonical_name, "<computed-property>");
}

fn index(
    service: &mut FirstSliceService,
    directory: &TempDir,
    mode: LibraryMode,
    cancellation: &Cancellation,
) -> (GenerationId, Arc<LibraryProvider>) {
    let provider = Arc::new(LibraryProvider::new(mode));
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
fn compiler_library_keys_preserve_native_graph_and_packets_through_durable_noop_reopen() {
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
    assert_selected(snapshot.document(), 0);
    let native = (
        field(snapshot.document()).id,
        references(snapshot.document()),
        snapshot
            .document()
            .entities
            .iter()
            .map(|entity| entity.id)
            .collect::<Vec<_>>(),
    );
    drop(snapshot);
    let (generation, provider) = index(
        &mut service,
        &directory,
        LibraryMode::Complete,
        &cancellation,
    );
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_selected(snapshot.document(), 1);
    assert_eq!(
        (
            field(snapshot.document()).id,
            references(snapshot.document()),
            snapshot
                .document()
                .entities
                .iter()
                .map(|entity| entity.id)
                .collect::<Vec<_>>()
        ),
        native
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
    assert_selected(snapshot.document(), 1);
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
fn compiler_library_keys_rebind_edits_restore_and_exact_source_reads() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let (first, provider) = index(
        &mut service,
        &directory,
        LibraryMode::Complete,
        &cancellation,
    );
    for (index, text) in [
        MAIN,
        "// unrelated prefix\n// λ😀\nexport const object = {[Symbol.iterator]: 1};\n",
        MAIN,
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(directory.path().join("main.ts"), text).unwrap();
        let generation = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        if index == 0 {
            assert_eq!(generation, first);
        }
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let proofs = assert_selected(snapshot.document(), 1);
        let source = field(snapshot.document()).evidence.source.clone().unwrap();
        assert_eq!(source.generation(), generation);
        assert_eq!(proofs[0].bracketed_name.file(), source.span().file());
        let start = usize::try_from(source.span().start_byte()).unwrap();
        let end = usize::try_from(source.span().end_byte()).unwrap();
        drop(snapshot);
        let reads = service
            .source_read_with_options_and_budget(
                generation,
                vec![source],
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0)
                    .with_encoding(SourceEncoding::Bytes),
                FirstSliceBudget::default(),
                &cancellation,
            )
            .unwrap();
        assert!(reads.data.execution.is_complete());
        assert_eq!(reads.data.chunks.len(), 1);
        assert_eq!(reads.data.chunks[0].bytes, text.as_bytes()[start..end]);
    }
    assert_eq!(provider.calls.load(Ordering::SeqCst), 3);
}

#[test]
fn compiler_library_keys_require_every_applicable_profile_and_observed_declarations() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    for mode in [
        LibraryMode::Legacy,
        LibraryMode::Empty,
        LibraryMode::MissingSecond,
        LibraryMode::Disagree,
    ] {
        let mut service = FirstSliceService::new(4).unwrap();
        let (generation, provider) = index(&mut service, &directory, mode, &cancellation);
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        assert_selected(snapshot.document(), 0);
        assert_eq!(packets(snapshot.document()).len(), 2);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn compiler_library_keys_refuse_invalid_library_capture_without_replacing_published_state() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    for mode in [LibraryMode::BadHash, LibraryMode::BadSpan] {
        let mut service = FirstSliceService::new(4).unwrap();
        let baseline = service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation;
        let provider = Arc::new(LibraryProvider::new(mode));
        service
            .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
            .unwrap();
        assert!(matches!(
            service.index_repository(directory.path(), &cancellation),
            Err(FirstSliceError::Adapter)
        ));
        assert_eq!(service.active_generation(), Some(baseline));
        let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
        assert_selected(snapshot.document(), 0);
        assert!(packets(snapshot.document()).is_empty());
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn compiler_library_keys_do_not_upgrade_observed_shadow_or_cancelled_capture() {
    let directory = fixture();
    fs::write(
        directory.path().join("main.ts"),
        "export function shadow(Symbol: unknown) { return {[Symbol.iterator]: 1}; }\n",
    )
    .unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let (baseline, _) = index(&mut service, &directory, LibraryMode::Shadow, &cancellation);
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_shadowed_runtime(snapshot.document());
    drop(snapshot);
    let provider = Arc::new(LibraryProvider::new(LibraryMode::Cancel));
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    // Identical provider inputs permit a no-op; change source to exercise the
    // capture cancellation boundary instead of the unchanged-generation path.
    fs::write(
        directory.path().join("main.ts"),
        "// changed source\nexport function shadow(Symbol: unknown) { return {[Symbol.iterator]: 1}; }\n",
    )
    .unwrap();
    let cancelled = Cancellation::new();
    assert!(matches!(
        service.index_repository(directory.path(), &cancelled),
        Err(FirstSliceError::Cancelled(
            CancellationReason::ClientRequest
        ))
    ));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(cancelled.reason(), Some(CancellationReason::ClientRequest));
    assert_eq!(service.active_generation(), Some(baseline));
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_shadowed_runtime(snapshot.document());
}
