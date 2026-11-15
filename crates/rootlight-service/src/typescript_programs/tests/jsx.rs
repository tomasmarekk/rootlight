//! Service lifecycle controls for selected compiler JSX source bindings.
//! A deterministic provider supplies observations; native markup/declaration
//! witnesses and resolver decisions remain production work without a compiler run.

use super::*;
use rootlight_ids::{FactId, GenerationId, SymbolId};
use rootlight_ir::{
    EntityRecord, TypeScriptCompilerJsx, TypeScriptCompilerJsxKind,
    decode_typescript_compiler_jsx_envelope,
};

const MAIN: &str = "// λ😀\nexport const Foo = () => Foo;\nexport const outer = <Foo />;\nexport function local(){\n  const Foo = () => null;\n  const inner = <Foo />;\n  return inner;\n}\nexport const intrinsic = <div />;\n";
const DEFINITIONS: &str = "// λ😀\ninterface NativeElements { div: unknown; }\ndeclare namespace JSX { interface IntrinsicElements extends NativeElements {} }\n";
const RULE: &str = "typescript-compiler-jsx-v1.host-selected-programs";
const REFERENCE: &str = "typescript.jsx_compiler_tag.reference";
const GAP: &str = "jsx-runtime-and-component-binding-unavailable";

#[derive(Clone, Copy)]
enum JsxMode {
    Complete,
    Legacy,
    Empty,
    MissingSecond,
    Disagree,
    WrongDefinition,
    StaleHash,
    Cancel,
    UnsetJsx,
}

struct JsxProvider {
    template: TypeScriptProgramRequest,
    mode: JsxMode,
    calls: AtomicUsize,
    exchanges: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
}

fn interval(text: &str, part: &str) -> serde_json::Value {
    let start = text.find(part).unwrap();
    json!({"start": start, "end": start + part.len()})
}

impl JsxProvider {
    fn new(mode: JsxMode) -> Self {
        let mut profiles = vec![
            json!({"id":"root", "config_path":"tsconfig.json", "options_overrides":{"jsx":1,"noEmit":true,"noLib":true}}),
        ];
        if matches!(mode, JsxMode::MissingSecond | JsxMode::Disagree) {
            profiles.push(json!({"id":"second", "config_path":"tsconfig.json", "options_overrides":{"jsx":1,"noEmit":true,"noLib":true}}));
        }
        if matches!(mode, JsxMode::UnsetJsx) {
            profiles[0]["options_overrides"]
                .as_object_mut()
                .unwrap()
                .remove("jsx");
        }
        Self { template: serde_json::from_value(json!({
            "schema":"rootlight.typescript_program_request/1", "request_id":"jsx-template",
            "compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},
            "profiles":profiles,"sources":[],"libraries":[],
            "limits":{"max_lookups":128,"max_output_bytes":65536,"max_program_files":16,"max_programs":2}
        })).unwrap(), mode, calls: AtomicUsize::new(0), exchanges: Mutex::new(Vec::new()) }
    }
}

impl FirstSliceTypeScriptProgramProvider for JsxProvider {
    fn identity(&self) -> ContentHash {
        content_hash(b"deterministic-jsx-observation-provider")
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
        if matches!(self.mode, JsxMode::Cancel) {
            cancellation.cancel(CancellationReason::ClientRequest);
            return Err(cancellation.check().unwrap_err().into());
        }
        let source = |path: &str| request.sources.iter().find(|s| s.path == path).unwrap();
        let main = &source("main.tsx").text;
        let definitions = &source("definitions.ts").text;
        let outer_declaration = if main.contains("Foo = () => Foo") {
            interval(main, "Foo = () => Foo")
        } else {
            interval(main, "function Foo(){return null}")
        };
        let outer_name_start = usize::try_from(outer_declaration["start"].as_u64().unwrap())
            .unwrap()
            + if main.contains("Foo = () => Foo") {
                0
            } else {
                "function ".len()
            };
        let inner_declaration = interval(main, "Foo = () => null");
        let inner_name_start =
            usize::try_from(inner_declaration["start"].as_u64().unwrap()).unwrap();
        let mut observations = Vec::new();
        for (index, (start, _)) in main.match_indices("<Foo />").enumerate() {
            let declaration = if index == 0 {
                outer_declaration.clone()
            } else {
                inner_declaration.clone()
            };
            let mut name_start = if index == 0 {
                outer_name_start
            } else {
                inner_name_start
            };
            if index == 0 && matches!(self.mode, JsxMode::WrongDefinition) {
                name_start += "Foo = () => ".len();
            }
            observations.push(json!({"source":"/__rootlight_project__/main.tsx", "element":{"start":start,"end":start+7},
                "tag":{"start":start+1,"end":start+4},"kind":"component","name":"Foo",
                "target":{"path":"/__rootlight_project__/main.tsx","declaration":declaration,"name":{"start":name_start,"end":name_start+3}}}));
        }
        assert_eq!(observations.len(), 2);
        let start = main.find("<div />").unwrap();
        observations.push(json!({"source":"/__rootlight_project__/main.tsx", "element":{"start":start,"end":start+7},
            "tag":{"start":start+1,"end":start+4},"kind":"intrinsic","name":"div",
            "target":{"path":"/__rootlight_project__/definitions.ts","declaration":interval(definitions,"div: unknown"),"name":interval(definitions,"div")}}));
        let mut members = request.sources.iter().filter(|s| s.path.ends_with(".ts") || s.path.ends_with(".tsx")).map(|s|
            json!({"path":format!("/__rootlight_project__/{}",s.path),"origin":"project","file_id":s.file_id,"content_hash":s.content_hash})
        ).collect::<Vec<_>>();
        if matches!(self.mode, JsxMode::StaleHash) {
            members
                .iter_mut()
                .find(|m| m["path"] == "/__rootlight_project__/main.tsx")
                .unwrap()["content_hash"] = json!("stale-source-hash");
        }
        let mut programs = Vec::new();
        let mut lookups = Vec::new();
        for (index, profile) in request.profiles.iter().enumerate() {
            let start = lookups.len();
            for path in ["tsconfig.json", "main.tsx", "definitions.ts"] {
                lookups.push(json!({"operation":"read_file","path":format!("/__rootlight_project__/{path}"),"outcome":"present","content_hash":source(path).content_hash}));
            }
            let mut program = json!({"id":profile.id,"config_path":profile.config_path,"effective_options":profile.options_overrides,
                "root_files":["/__rootlight_project__/main.tsx","/__rootlight_project__/definitions.ts"],"source_files":members,
                "imports":[],"diagnostics":[],"lookup_start":start,"lookup_end":lookups.len(),
                "configuration_lookup_end":start+1,"configuration_diagnostics":[]});
            if matches!(self.mode, JsxMode::UnsetJsx) {
                program["diagnostics"] = json!([{"code":17004,"category":"error","message":"Cannot use JSX unless the '--jsx' flag is provided."}]);
            }
            if !matches!(self.mode, JsxMode::Legacy) {
                let mut rows = observations.clone();
                if matches!(self.mode, JsxMode::Empty)
                    || (index == 1 && matches!(self.mode, JsxMode::MissingSecond))
                {
                    rows.clear();
                }
                if index == 1 && matches!(self.mode, JsxMode::Disagree) {
                    rows[0]["target"]["declaration"] = inner_declaration.clone();
                    rows[0]["target"]["name"] =
                        json!({"start":inner_name_start,"end":inner_name_start+3});
                }
                program["jsx_bindings"] = json!(rows);
            }
            programs.push(program);
        }
        let response = serde_json::to_vec(&json!({"schema":"rootlight.typescript_program_result/1","request_id":request.request_id,
            "compiler_version":request.compiler.version,"bundle_digest":request.compiler.bundle_digest,
            "programs":programs,"lookups":lookups,"scope":"compiler_program_only"})).unwrap();
        if !matches!(self.mode, JsxMode::StaleHash) {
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
    for (path, text) in [
        (
            "tsconfig.json",
            "{\"compilerOptions\":{\"jsx\":\"preserve\",\"noEmit\":true,\"noLib\":true},\"files\":[\"main.tsx\",\"definitions.ts\"]}\n",
        ),
        ("main.tsx", MAIN),
        ("definitions.ts", DEFINITIONS),
    ] {
        fs::write(directory.path().join(path), text).unwrap();
    }
    directory
}

fn elements(document: &NormalizedIrDocument) -> Vec<&EntityRecord> {
    let mut elements = document
        .entities
        .iter()
        .filter(|e| e.kind == EntityKind::MarkupElement)
        .collect::<Vec<_>>();
    elements.sort_by_key(|e| e.evidence.source.as_ref().unwrap().span());
    assert_eq!(elements.len(), 3);
    elements
}

fn native_state(document: &NormalizedIrDocument) -> Vec<(SymbolId, FactId, Vec<FactId>)> {
    let neutral = rootlight_ir::GenerationNeutralFactIdIndex::new(
        document,
        &IrLimits::default(),
        &rootlight_ir::ExtensionSupport::default(),
        || true,
    )
    .unwrap();
    elements(document)
        .into_iter()
        .map(|e| {
            let definitions = document
                .occurrences
                .iter()
                .filter(|o| {
                    o.role == OccurrenceRole::Definition
                        && o.target == (OccurrenceTarget::Resolved { symbol: e.id })
                })
                .collect::<Vec<_>>();
            assert_eq!(definitions.len(), 1);
            assert_eq!(definitions[0].syntax_kind, "typescript.jsx_name.definition");
            let contains = document
                .relations
                .iter()
                .filter(|r| {
                    r.predicate == RelationPredicate::Contains
                        && r.object == RelationEndpoint::Entity(e.id)
                })
                .map(|r| neutral.get(r.id).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(contains.len(), 1);
            (e.id, neutral.get(definitions[0].id).unwrap(), contains)
        })
        .collect()
}

fn assert_selected(document: &NormalizedIrDocument, count: usize) -> Vec<TypeScriptCompilerJsx> {
    let mut proofs = Vec::new();
    for envelope in document
        .extensions
        .iter()
        .filter(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE)
    {
        let proof = decode_typescript_compiler_jsx_envelope(envelope).unwrap();
        let element = document
            .entities
            .iter()
            .find(|e| e.id == proof.element)
            .unwrap();
        assert_eq!(element.kind, EntityKind::MarkupElement);
        assert_eq!(element.canonical_name, proof.name);
        assert_eq!(envelope.evidence.source, element.evidence.source);
        let target = document
            .entities
            .iter()
            .find(|e| e.id == proof.target)
            .unwrap();
        assert_eq!(target.canonical_name, proof.name);
        assert_eq!(
            target.kind,
            if proof.kind == TypeScriptCompilerJsxKind::Component {
                EntityKind::Variable
            } else {
                EntityKind::Field
            }
        );
        for (symbol, span) in [
            (proof.element, proof.tag),
            (proof.target, proof.declaration_name.span()),
        ] {
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|o| o.role == OccurrenceRole::Definition
                        && o.source.span() == span
                        && o.target == (OccurrenceTarget::Resolved { symbol }))
                    .count(),
                1
            );
        }
        let compiler = document
            .provenance
            .iter()
            .find(|p| p.id == envelope.provenance)
            .unwrap();
        assert_eq!(compiler.producer_kind, ProducerKind::Compiler);
        assert_eq!(compiler.producer.name(), "rootlight-typescript-program");
        assert_eq!(proof.context, compiler.build_context.digest());
        assert_eq!(proof.context, compiler.producer.configuration_hash());
        assert_eq!(proof.bundle, compiler.binary_digest);
        assert_eq!(
            proof.inventory,
            rootlight_ir::typescript_compiler_module_inventory(&document.files, || true).unwrap()
        );
        assert!(!proof.profiles.is_empty());
        for profile in &proof.profiles {
            assert!(!profile.configuration_sources.is_empty());
            for source in &profile.configuration_sources {
                let file = document
                    .files
                    .iter()
                    .find(|file| file.id == source.span().file())
                    .unwrap();
                assert_eq!(source.repository(), document.repository);
                assert_eq!(source.generation(), document.generation);
                assert_eq!(source.content_hash(), file.content_hash);
                assert_eq!(
                    (source.span().start_byte(), source.span().end_byte()),
                    (0, file.byte_length)
                );
            }
        }
        assert!(
            envelope
                .evidence
                .derivation
                .contains(&FactRef::Fact(compiler.id))
        );
        let captures = document
            .extensions
            .iter()
            .filter(|e| {
                e.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE
                    && e.provenance == compiler.id
            })
            .collect::<Vec<_>>();
        assert!(!captures.is_empty());
        for capture in captures {
            assert!(
                envelope
                    .evidence
                    .derivation
                    .contains(&FactRef::Fact(capture.id))
            );
        }
        for source in [&proof.declaration, &proof.declaration_name] {
            let file = document
                .files
                .iter()
                .find(|f| f.id == source.span().file())
                .unwrap();
            assert_eq!(source.repository(), document.repository);
            assert_eq!(source.generation(), document.generation);
            assert_eq!(source.content_hash(), file.content_hash);
        }
        let refs = document
            .occurrences
            .iter()
            .filter(|o| {
                o.role == OccurrenceRole::Reference
                    && o.syntax_kind == REFERENCE
                    && o.source.span() == proof.tag
            })
            .collect::<Vec<_>>();
        assert_eq!(refs.len(), 1);
        assert_eq!(
            refs[0].target,
            OccurrenceTarget::Resolved {
                symbol: proof.target
            }
        );
        let edges = document
            .relations
            .iter()
            .filter(|r| {
                r.predicate == RelationPredicate::RefersTo
                    && r.subject == RelationEndpoint::Occurrence(refs[0].id)
                    && r.object == RelationEndpoint::Entity(proof.target)
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), 1);
        for id in [refs[0].provenance, edges[0].provenance] {
            let provenance = document.provenance.iter().find(|p| p.id == id).unwrap();
            assert_eq!(provenance.rule.as_deref(), Some(RULE));
            assert!(
                provenance
                    .derivation_parents
                    .contains(&FactRef::Fact(envelope.id))
            );
        }
        assert!(!document.skipped_regions.iter().any(|g|g.detail==GAP && g.source==*envelope.evidence.source.as_ref().unwrap()));
        proofs.push(proof);
    }
    assert_eq!(proofs.len(), count);
    assert!(
        !document
            .relations
            .iter()
            .any(|r| r.predicate == RelationPredicate::Calls)
    );
    proofs.sort_by_key(|p| p.tag);
    proofs
}

fn assert_unqualified(document: &NormalizedIrDocument) {
    assert_selected(document, 0);
    for element in elements(document) {
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|g| g.detail == GAP && g.source == *element.evidence.source.as_ref().unwrap())
        );
    }
    assert!(!document.occurrences.iter().any(
        |o| o.syntax_kind == REFERENCE && matches!(o.target, OccurrenceTarget::Resolved { .. })
    ));
}

fn index(
    service: &mut FirstSliceService,
    directory: &TempDir,
    mode: JsxMode,
    cancellation: &Cancellation,
) -> (GenerationId, Arc<JsxProvider>) {
    let provider = Arc::new(JsxProvider::new(mode));
    service
        .configure_typescript_program_provider(Some(provider.clone()), cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), cancellation)
        .unwrap()
        .generation;
    (generation, provider)
}

fn exact_reads(
    service: &mut FirstSliceService,
    generation: GenerationId,
    expected: Vec<(SourceRef, Vec<u8>)>,
    cancellation: &Cancellation,
) {
    let reads = service
        .source_read_with_options_and_budget(
            generation,
            expected.iter().map(|(s, _)| s.clone()).collect(),
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            cancellation,
        )
        .unwrap();
    assert!(reads.data.execution.is_complete());
    assert_eq!(reads.data.chunks.len(), expected.len());
    for (chunk, (_, bytes)) in reads.data.chunks.iter().zip(expected) {
        assert_eq!(chunk.bytes, bytes);
    }
}

#[test]
fn jsx_compiler_bindings_preserve_markup_and_packets_through_durable_noop_reopen() {
    let directory = fixture();
    let state = temporary();
    let cancellation = Cancellation::new();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    let first = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(first).unwrap();
    assert_unqualified(snapshot.document());
    let before = native_state(snapshot.document());
    drop(snapshot);
    let (generation, provider) = index(&mut service, &directory, JsxMode::Complete, &cancellation);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let proofs = assert_selected(snapshot.document(), 3);
    assert_eq!(native_state(snapshot.document()), before);
    assert_ne!(proofs[0].target, proofs[1].target);
    assert_eq!(
        proofs
            .iter()
            .map(|p| p.kind)
            .filter(|k| *k == TypeScriptCompilerJsxKind::Component)
            .count(),
        2
    );
    let packets = packets(snapshot.document());
    let observed = provider.exchanges.lock().unwrap();
    assert_eq!(packets["request"], observed[0].0);
    assert_eq!(packets["response"], observed[0].1);
    drop(observed);
    let mut reads = Vec::new();
    for proof in &proofs {
        let element = snapshot
            .document()
            .entities
            .iter()
            .find(|e| e.id == proof.element)
            .unwrap();
        for source in [
            element.evidence.source.clone().unwrap(),
            proof.declaration_name.clone(),
        ] {
            let file = snapshot
                .document()
                .files
                .iter()
                .find(|f| f.id == source.span().file())
                .unwrap();
            let bytes = fs::read(directory.path().join(&file.path)).unwrap();
            let selected = bytes[usize::try_from(source.span().start_byte()).unwrap()
                ..usize::try_from(source.span().end_byte()).unwrap()]
                .to_vec();
            reads.push((source, selected));
        }
    }
    drop(snapshot);
    exact_reads(&mut service, generation, reads, &cancellation);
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
    assert_selected(snapshot.document(), 3);
    assert_eq!(super::packets(snapshot.document()), packets);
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
fn jsx_compiler_bindings_rebind_after_body_prefix_edits_and_source_restore() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let (first, provider) = index(&mut service, &directory, JsxMode::Complete, &cancellation);
    let snapshot = service.loaded_generation_snapshot(first).unwrap();
    assert_selected(snapshot.document(), 3);
    drop(snapshot);
    let changed = format!(
        "// unrelated prefix\n{}",
        MAIN.replace("return inner;", "/* body */ return inner;")
    );
    fs::write(directory.path().join("main.tsx"), changed).unwrap();
    let second = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    assert_ne!(first, second);
    let snapshot = service.loaded_generation_snapshot(second).unwrap();
    assert_selected(snapshot.document(), 3);
    drop(snapshot);
    fs::write(directory.path().join("main.tsx"), MAIN).unwrap();
    let restored = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(restored).unwrap();
    assert_selected(snapshot.document(), 3);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 3);
    drop(snapshot);
    let mut unset_service = FirstSliceService::new(4).unwrap();
    let (generation, provider) = index(
        &mut unset_service,
        &directory,
        JsxMode::UnsetJsx,
        &cancellation,
    );
    let snapshot = unset_service
        .loaded_generation_snapshot(generation)
        .unwrap();
    assert_selected(snapshot.document(), 3);
    let response: serde_json::Value =
        serde_json::from_slice(&provider.exchanges.lock().unwrap()[0].1).unwrap();
    assert_eq!(response["programs"][0]["diagnostics"][0]["code"], 17004);
}

#[test]
fn jsx_compiler_bindings_require_observations_from_every_applicable_profile() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    for mode in [JsxMode::Legacy, JsxMode::Empty, JsxMode::MissingSecond] {
        let mut service = FirstSliceService::new(4).unwrap();
        let (generation, provider) = index(&mut service, &directory, mode, &cancellation);
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        assert_unqualified(snapshot.document());
        assert_eq!(packets(snapshot.document()).len(), 2);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn jsx_compiler_profile_disagreement_withholds_only_the_conflicting_element() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let (generation, _) = index(&mut service, &directory, JsxMode::Disagree, &cancellation);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let proofs = assert_selected(snapshot.document(), 2);
    assert!(proofs.iter().all(|p| p.profiles.len() == 2));
    let first = elements(snapshot.document())[0];
    assert!(!proofs.iter().any(|p| p.element == first.id));
    assert!(
        snapshot
            .document()
            .skipped_regions
            .iter()
            .any(|g| g.detail == GAP && g.source == *first.evidence.source.as_ref().unwrap())
    );
}

#[test]
fn jsx_compiler_observations_cannot_replace_native_kind_or_own_definition() {
    let cancellation = Cancellation::new();
    for mode in [JsxMode::Complete, JsxMode::WrongDefinition] {
        let directory = fixture();
        if matches!(mode, JsxMode::Complete) {
            fs::write(
                directory.path().join("main.tsx"),
                MAIN.replace(
                    "export const Foo = () => Foo;",
                    "export function Foo(){return null}",
                ),
            )
            .unwrap();
        }
        let mut service = FirstSliceService::new(4).unwrap();
        let (generation, _) = index(&mut service, &directory, mode, &cancellation);
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let proofs = assert_selected(snapshot.document(), 2);
        let first = elements(snapshot.document())[0];
        assert!(!proofs.iter().any(|p| p.element == first.id));
        assert!(
            snapshot
                .document()
                .skipped_regions
                .iter()
                .any(|g| g.detail == GAP && g.source == *first.evidence.source.as_ref().unwrap())
        );
    }
}

#[test]
fn jsx_compiler_stale_capture_hash_cannot_publish_a_new_binding_generation() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let baseline = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    service
        .configure_typescript_program_provider(
            Some(Arc::new(JsxProvider::new(JsxMode::StaleHash))),
            &cancellation,
        )
        .unwrap();
    assert!(matches!(
        service.index_repository(directory.path(), &cancellation),
        Err(FirstSliceError::Adapter)
    ));
    assert_eq!(service.active_generation(), Some(baseline));
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_unqualified(snapshot.document());
}

#[test]
fn jsx_compiler_bindings_map_utf16_tags_and_intrinsic_declarations_to_physical_source_reads() {
    let directory = fixture();
    let utf16 = |text: &str| {
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    };
    let main = utf16(MAIN);
    let definitions = utf16(DEFINITIONS);
    fs::write(directory.path().join("main.tsx"), &main).unwrap();
    fs::write(directory.path().join("definitions.ts"), &definitions).unwrap();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let (generation, _) = index(&mut service, &directory, JsxMode::Complete, &cancellation);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let proofs = assert_selected(snapshot.document(), 3);
    let mut reads = Vec::new();
    for proof in &proofs {
        let utf8_start = MAIN
            .match_indices(if proof.kind == TypeScriptCompilerJsxKind::Intrinsic {
                "<div />"
            } else {
                "<Foo />"
            })
            .map(|(start, _)| start)
            .find(|&start| {
                2 + MAIN[..start + 1].encode_utf16().count() * 2
                    == usize::try_from(proof.tag.start_byte()).unwrap()
            })
            .unwrap();
        assert_eq!(
            proof.tag.start_byte(),
            u64::try_from(2 + MAIN[..utf8_start + 1].encode_utf16().count() * 2).unwrap()
        );
        assert_eq!(proof.tag.end_byte() - proof.tag.start_byte(), 6);
        let file = snapshot
            .document()
            .files
            .iter()
            .find(|f| f.id == proof.tag.file())
            .unwrap();
        let source = SourceRef::new(
            snapshot.document().repository,
            generation,
            proof.tag,
            file.content_hash,
            None,
        );
        reads.push((
            source,
            main[usize::try_from(proof.tag.start_byte()).unwrap()
                ..usize::try_from(proof.tag.end_byte()).unwrap()]
                .to_vec(),
        ));
        let target_file = snapshot
            .document()
            .files
            .iter()
            .find(|f| f.id == proof.declaration.span().file())
            .unwrap();
        let bytes = if target_file.path == "main.tsx" {
            &main
        } else {
            &definitions
        };
        reads.push((
            proof.declaration.clone(),
            bytes[usize::try_from(proof.declaration.span().start_byte()).unwrap()
                ..usize::try_from(proof.declaration.span().end_byte()).unwrap()]
                .to_vec(),
        ));
    }
    drop(snapshot);
    exact_reads(&mut service, generation, reads, &cancellation);
}

#[test]
fn jsx_compiler_capture_cancellation_preserves_the_published_markup_and_gaps() {
    let directory = fixture();
    let mut service = FirstSliceService::new(4).unwrap();
    let baseline = service
        .index_repository(directory.path(), &Cancellation::new())
        .unwrap()
        .generation;
    service
        .configure_typescript_program_provider(
            Some(Arc::new(JsxProvider::new(JsxMode::Cancel))),
            &Cancellation::new(),
        )
        .unwrap();
    let cancellation = Cancellation::new();
    assert!(matches!(
        service.index_repository(directory.path(), &cancellation),
        Err(FirstSliceError::Cancelled(
            CancellationReason::ClientRequest
        ))
    ));
    assert_eq!(service.active_generation(), Some(baseline));
    let snapshot = service.loaded_generation_snapshot(baseline).unwrap();
    assert_unqualified(snapshot.document());
}
