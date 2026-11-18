//! Property source proofs preserve one native member Reference across indexing.
//! Mock packets test custody and retraction; independent fixed-driver Node tests
//! establish actual checker observations without claiming runtime value origins.

use super::*;
use rootlight_ids::GenerationId;
use rootlight_ir::{
    EntityKind, TypeScriptCompilerProperty, decode_typescript_compiler_property_envelope,
};

const RULE: &str = "typescript-compiler-property-v1.host-selected-programs";
const REFERENCE: &str = "typescript.member_name.reference";

#[path = "property/package_context.rs"]
mod package_context;

#[derive(Clone, Copy)]
struct Names {
    consumer: &'static str,
    contract: &'static str,
    factory: &'static str,
    interface: &'static str,
    receiver: &'static str,
    field: &'static str,
}
const ORIGINAL: Names = Names {
    consumer: "consumer.ts",
    contract: "contract.ts",
    factory: "factory.ts",
    interface: "Factory",
    receiver: "factory",
    field: "build",
};
const RENAMED: Names = Names {
    consumer: "use.ts",
    contract: "api.ts",
    factory: "supply.ts",
    interface: "Maker",
    receiver: "supply",
    field: "製造",
};
#[derive(Clone, Copy)]
enum Mode {
    Complete,
    MethodTarget,
    TwoComplete,
    Legacy,
    Empty,
    MissingSecond,
    Disagree,
    Duplicate,
    WrongSpan,
    WrongKind,
    StaleHash,
    Unavailable,
    Cancel,
}
struct Provider {
    names: Names,
    mode: Mode,
    template: TypeScriptProgramRequest,
    calls: AtomicUsize,
}
fn interval(text: &str, part: &str) -> serde_json::Value {
    let start = text.find(part).unwrap();
    json!({"start":start,"end":start+part.len()})
}
impl Provider {
    fn new(names: Names, mode: Mode) -> Self {
        let mut profiles = vec![
            json!({"id":"first","config_path":"tsconfig.json","options_overrides":{"noEmit":true,"noLib":true}}),
        ];
        if matches!(
            mode,
            Mode::TwoComplete | Mode::MissingSecond | Mode::Disagree
        ) {
            profiles.push(json!({"id":"second","config_path":"tsconfig.json","options_overrides":{"noEmit":true,"noLib":true}}));
        }
        Self{names,mode,calls:AtomicUsize::new(0),template:serde_json::from_value(json!({
            "schema":"rootlight.typescript_program_request/1","request_id":"property-template",
            "compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},"profiles":profiles,"sources":[],"libraries":[],
            "limits":{"max_lookups":256,"max_output_bytes":65536,"max_program_files":32,"max_programs":2}})).unwrap()}
    }
}
impl FirstSliceTypeScriptProgramProvider for Provider {
    fn identity(&self) -> ContentHash {
        content_hash(b"deterministic-property-observation-provider")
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
        if matches!(self.mode, Mode::Cancel) {
            cancellation.cancel(CancellationReason::ClientRequest);
            return Err(cancellation.check().unwrap_err().into());
        }
        let source = |path: &str| request.sources.iter().find(|s| s.path == path).unwrap();
        let names = self.names;
        let main = &source(names.consumer).text;
        let contract = &source(names.contract).text;
        let access = format!("{}.{}", names.receiver, names.field);
        let access_range = interval(main, &access);
        let start = usize::try_from(access_range["start"].as_u64().unwrap()).unwrap();
        let member = start + names.receiver.len() + 1;
        let declaration = if matches!(self.mode, Mode::MethodTarget) {
            format!("{}(value: number): number", names.field)
        } else {
            format!("{}: (value: number) => number", names.field)
        };
        let target = interval(contract, &declaration);
        let target_start = usize::try_from(target["start"].as_u64().unwrap()).unwrap();
        let observed = json!({"source":format!("/__rootlight_project__/{}",names.consumer),"access":access_range,
            "receiver":{"start":start,"end":start+names.receiver.len()},"member":{"start":member,"end":member+names.field.len()},
            "name":names.field,"kind":"property_signature","target":{"path":format!("/__rootlight_project__/{}",names.contract),
                "declaration":target,"name":{"start":target_start,"end":target_start+names.field.len()}}});
        let mut members=request.sources.iter().filter(|s|s.path.ends_with(".ts")).map(|s|json!({
            "path":format!("/__rootlight_project__/{}",s.path),"origin":"project","file_id":s.file_id,"content_hash":s.content_hash})).collect::<Vec<_>>();
        if matches!(self.mode, Mode::StaleHash) {
            members
                .iter_mut()
                .find(|m| m["path"] == format!("/__rootlight_project__/{}", names.consumer))
                .unwrap()["content_hash"] = json!("stale");
        }
        let mut programs = Vec::new();
        let mut lookups = Vec::new();
        for (index, profile) in request.profiles.iter().enumerate() {
            let lookup_start = lookups.len();
            for input in &request.sources {
                lookups.push(json!({"operation":"read_file","path":format!("/__rootlight_project__/{}",input.path),"outcome":"present","content_hash":input.content_hash}));
            }
            // The configuration is first in an explicitly authored lookup order.
            let config = lookup_start
                + lookups[lookup_start..]
                    .iter()
                    .position(|l| l["path"] == "/__rootlight_project__/tsconfig.json")
                    .unwrap();
            lookups.swap(lookup_start, config);
            if matches!(self.mode, Mode::Unavailable) {
                lookups.push(json!({"operation":"read_file","path":"/__rootlight_project__/missing.d.ts","outcome":"not_admitted"}));
            }
            let mut rows = vec![observed.clone()];
            if matches!(self.mode, Mode::Empty)
                || (index == 1 && matches!(self.mode, Mode::MissingSecond))
            {
                rows.clear();
            }
            if index == 1 && matches!(self.mode, Mode::Disagree) {
                let other = &source("other.ts").text;
                let target = interval(other, &declaration);
                let target_start = usize::try_from(target["start"].as_u64().unwrap()).unwrap();
                rows[0]["target"] = json!({"path":"/__rootlight_project__/other.ts","declaration":target,"name":{"start":target_start,"end":target_start+names.field.len()}});
            }
            if matches!(self.mode, Mode::Duplicate) {
                rows.push(rows[0].clone());
            }
            if matches!(self.mode, Mode::WrongSpan) {
                rows[0]["member"]["start"] = json!(member + 1);
            }
            if matches!(self.mode, Mode::WrongKind) {
                rows[0]["kind"] = json!("method");
            }
            let mut program = json!({"id":profile.id,"config_path":profile.config_path,"effective_options":profile.options_overrides,
                "root_files":members.iter().map(|m|m["path"].clone()).collect::<Vec<_>>(),"source_files":members,
                "imports":[],"diagnostics":[],"lookup_start":lookup_start,"lookup_end":lookups.len(),
                "configuration_lookup_end":lookup_start+1,"configuration_diagnostics":[]});
            if !matches!(self.mode, Mode::Legacy) {
                program["property_bindings"] = json!(rows);
            }
            programs.push(program);
        }
        Ok(serde_json::to_vec(&json!({"schema":"rootlight.typescript_program_result/1","request_id":request.request_id,
            "compiler_version":request.compiler.version,"bundle_digest":request.compiler.bundle_digest,
            "programs":programs,"lookups":lookups,"scope":"compiler_program_only"})).unwrap())
    }
}
fn fixture(names: Names, other: bool) -> TempDir {
    let root = temporary();
    let main = format!(
        "// λ😀\nimport {} from './{}'; const result = {}.{}(1); export function {}(value: number) {{ return value }}\n",
        names.receiver,
        names.factory.trim_end_matches(".ts"),
        names.receiver,
        names.field,
        names.field
    );
    let contract = format!(
        "// λ😀\nexport interface {} {{ (value: number): number; {}: (value: number) => number; [key: string]: any }}\n",
        names.interface, names.field
    );
    let factory = format!(
        "import type {{ {} }} from './{}'; declare const {}: {}; export default {};\n",
        names.interface,
        names.contract.trim_end_matches(".ts"),
        names.receiver,
        names.interface,
        names.receiver
    );
    let mut files = vec![names.consumer, names.contract, names.factory];
    if other {
        files.push("other.ts");
    }
    fs::write(
        root.path().join("tsconfig.json"),
        serde_json::to_vec(&json!({"compilerOptions":{"noEmit":true,"noLib":true},"files":files}))
            .unwrap(),
    )
    .unwrap();
    for (path, text) in [
        (names.consumer, main),
        (names.contract, contract),
        (names.factory, factory),
    ] {
        fs::write(root.path().join(path), text).unwrap();
    }
    if other {
        fs::write(
            root.path().join("other.ts"),
            format!(
                "export interface Other {{ {}: (value: number) => number }}",
                names.field
            ),
        )
        .unwrap();
    }
    root
}
fn index(
    service: &mut FirstSliceService,
    root: &TempDir,
    names: Names,
    mode: Mode,
) -> GenerationId {
    service
        .configure_typescript_program_provider(
            Some(Arc::new(Provider::new(names, mode))),
            &Cancellation::new(),
        )
        .unwrap();
    service
        .index_repository(root.path(), &Cancellation::new())
        .unwrap()
        .generation
}
fn proof(document: &NormalizedIrDocument) -> TypeScriptCompilerProperty {
    let rows = document
        .extensions
        .iter()
        .filter(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1);
    let proof = decode_typescript_compiler_property_envelope(rows[0]).unwrap();
    let target = document
        .entities
        .iter()
        .find(|e| e.id == proof.target)
        .unwrap();
    assert_eq!(target.kind, EntityKind::Field);
    let references = document
        .occurrences
        .iter()
        .filter(|r| {
            r.role == OccurrenceRole::Reference
                && r.syntax_kind == REFERENCE
                && r.source.span() == proof.member
        })
        .collect::<Vec<_>>();
    assert_eq!(references.len(), 1);
    let reference = references[0];
    assert_eq!(
        reference.target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
    let producer = document
        .provenance
        .iter()
        .find(|p| p.id == reference.provenance)
        .unwrap();
    assert_eq!(producer.rule.as_deref(), Some(RULE));
    assert!(
        producer
            .derivation_parents
            .contains(&FactRef::Fact(proof.native_provenance))
    );
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|r| r.subject == RelationEndpoint::Occurrence(reference.id)
                && r.predicate == RelationPredicate::RefersTo
                && r.object == RelationEndpoint::Entity(target.id))
            .count(),
        1
    );
    assert!(
        !document
            .relations
            .iter()
            .any(|r| r.predicate == RelationPredicate::Calls
                && r.object == RelationEndpoint::Entity(target.id))
    );
    proof
}

fn assert_same_written_property(
    indexed: &NormalizedIrDocument,
    indexed_proof: &TypeScriptCompilerProperty,
    fresh: &NormalizedIrDocument,
    fresh_proof: &TypeScriptCompilerProperty,
) {
    assert_ne!(indexed.repository, fresh.repository);
    assert_ne!(indexed_proof.target, fresh_proof.target);
    assert_eq!(indexed_proof.name, fresh_proof.name);
    assert_eq!(indexed_proof.kind, fresh_proof.kind);
    for (indexed_span, fresh_span, path) in [
        (
            indexed_proof.receiver,
            fresh_proof.receiver,
            ORIGINAL.consumer,
        ),
        (indexed_proof.member, fresh_proof.member, ORIGINAL.consumer),
        (
            indexed_proof.declaration.span(),
            fresh_proof.declaration.span(),
            ORIGINAL.contract,
        ),
        (
            indexed_proof.declaration_name.span(),
            fresh_proof.declaration_name.span(),
            ORIGINAL.contract,
        ),
    ] {
        let indexed_file = indexed
            .files
            .iter()
            .find(|file| file.id == indexed_span.file())
            .unwrap();
        let fresh_file = fresh
            .files
            .iter()
            .find(|file| file.id == fresh_span.file())
            .unwrap();
        assert_eq!(indexed_file.path, path);
        assert_eq!(fresh_file.path, path);
        assert_eq!(indexed_file.content_hash, fresh_file.content_hash);
        assert_eq!(indexed_file.byte_length, fresh_file.byte_length);
        assert_eq!(indexed_span.start_byte(), fresh_span.start_byte());
        assert_eq!(indexed_span.end_byte(), fresh_span.end_byte());
    }
    for (document, certificate) in [(indexed, indexed_proof), (fresh, fresh_proof)] {
        let field = document
            .entities
            .iter()
            .find(|entity| entity.id == certificate.target)
            .unwrap();
        assert_eq!(field.canonical_name, ORIGINAL.field);
        assert_eq!(
            field.evidence.source.as_ref(),
            Some(&certificate.declaration)
        );
        let Some(rootlight_ir::ContainerRef::Entity(owner)) = field.container else {
            panic!("the written Field keeps its Interface owner");
        };
        let owner = document
            .entities
            .iter()
            .find(|entity| entity.id == owner)
            .unwrap();
        assert_eq!(owner.kind, EntityKind::Interface);
        assert_eq!(owner.canonical_name, ORIGINAL.interface);
    }
}

#[test]
fn property_compiler_reference_preserves_native_source_owner_confidence_and_retracts_before_bounded_work()
 {
    for names in [ORIGINAL, RENAMED] {
        let root = fixture(names, false);
        let mut service = FirstSliceService::new(4).unwrap();
        let native = service
            .index_repository(root.path(), &Cancellation::new())
            .unwrap()
            .generation;
        let native = service
            .loaded_generation_snapshot(native)
            .unwrap()
            .document()
            .occurrences
            .iter()
            .find(|r| r.syntax_kind == REFERENCE)
            .unwrap()
            .clone();
        let generation = index(&mut service, &root, names, Mode::Complete);
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let selected = proof(document);
        let reference = document
            .occurrences
            .iter()
            .find(|r| r.syntax_kind == REFERENCE && r.source.span() == selected.member)
            .unwrap();
        assert_eq!(reference.source.span(), native.source.span());
        assert_eq!(reference.enclosing, native.enclosing);
        assert_eq!(reference.confidence, native.confidence);
        assert_eq!(reference.syntax_kind, native.syntax_kind);
        assert_eq!(
            reference.evidence.source.as_ref().unwrap().span(),
            native.evidence.source.as_ref().unwrap().span()
        );
        let mut removed = document.clone();
        removed
            .extensions
            .retain(|e| e.namespace != rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE);
        drop(snapshot);
        let engine = rootlight_resolve::ResolutionEngine::new(
            rootlight_resolve::ResolutionLimits::with_work_limit(5, 1).unwrap(),
        );
        let (retracted, _) = engine
            .apply_document_bounded(
                removed,
                rootlight_resolve::ResolverFactContext::new(content_hash(b"property-retraction")),
                &Cancellation::new(),
            )
            .unwrap();
        let reference = retracted
            .occurrences
            .iter()
            .find(|r| r.syntax_kind == REFERENCE && r.source.span() == selected.member)
            .unwrap();
        assert!(matches!(
            reference.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert_eq!(reference.provenance, selected.native_provenance);
        assert_eq!(reference.confidence, native.confidence);
        assert!(
            !retracted
                .provenance
                .iter()
                .any(|p| p.rule.as_deref() == Some(RULE))
        );
    }
}
#[test]
fn property_compiler_proofs_require_complete_applicable_programs_and_all_lookup_admission() {
    for mode in [
        Mode::Legacy,
        Mode::Empty,
        Mode::MissingSecond,
        Mode::Disagree,
        Mode::Unavailable,
    ] {
        let root = fixture(ORIGINAL, matches!(mode, Mode::Disagree));
        let mut service = FirstSliceService::new(4).unwrap();
        let generation = index(&mut service, &root, ORIGINAL, mode);
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        assert!(
            !snapshot
                .document()
                .extensions
                .iter()
                .any(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
        );
        assert!(
            snapshot
                .document()
                .occurrences
                .iter()
                .filter(|r| r.syntax_kind == REFERENCE)
                .all(|r| matches!(r.target, OccurrenceTarget::Unresolved { .. }))
        );
    }
}
#[test]
fn property_compiler_invalid_observations_and_cancellation_preserve_prior_generation() {
    for mode in [
        Mode::Duplicate,
        Mode::WrongSpan,
        Mode::WrongKind,
        Mode::StaleHash,
        Mode::Cancel,
    ] {
        let root = fixture(ORIGINAL, false);
        let mut service = FirstSliceService::new(4).unwrap();
        let baseline = service
            .index_repository(root.path(), &Cancellation::new())
            .unwrap()
            .generation;
        service
            .configure_typescript_program_provider(
                Some(Arc::new(Provider::new(ORIGINAL, mode))),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(
            service
                .index_repository(root.path(), &Cancellation::new())
                .is_err()
        );
        assert_eq!(service.active_generation(), Some(baseline));
    }
}
#[test]
fn property_compiler_reference_survives_noop_edit_restore_and_fresh_comparison() {
    let root = fixture(ORIGINAL, false);
    let mut service = FirstSliceService::new(8).unwrap();
    let first = index(&mut service, &root, ORIGINAL, Mode::Complete);
    let initial = proof(
        service
            .loaded_generation_snapshot(first)
            .unwrap()
            .document(),
    );
    assert_eq!(
        service
            .index_repository(root.path(), &Cancellation::new())
            .unwrap()
            .generation,
        first
    );
    let path = root.path().join(ORIGINAL.consumer);
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("// changed λ😀\n{original}")).unwrap();
    let edited = service
        .index_repository(root.path(), &Cancellation::new())
        .unwrap()
        .generation;
    let changed_snapshot = service.loaded_generation_snapshot(edited).unwrap();
    let changed = proof(changed_snapshot.document());
    assert!(changed.member.start_byte() > initial.member.start_byte());
    let mut fresh = FirstSliceService::new(4).unwrap();
    let fresh_generation = index(&mut fresh, &root, ORIGINAL, Mode::Complete);
    let fresh_snapshot = fresh.loaded_generation_snapshot(fresh_generation).unwrap();
    let expected = proof(fresh_snapshot.document());
    assert_same_written_property(
        changed_snapshot.document(),
        &changed,
        fresh_snapshot.document(),
        &expected,
    );
    fs::write(path, original).unwrap();
    let restored = service
        .index_repository(root.path(), &Cancellation::new())
        .unwrap()
        .generation;
    let restored = proof(
        service
            .loaded_generation_snapshot(restored)
            .unwrap()
            .document(),
    );
    assert_eq!(restored.member, initial.member);
    assert_eq!(restored.target, initial.target);
}

#[test]
fn property_compiler_profiles_agree_before_conflicting_or_missing_profile_controls() {
    let root = fixture(ORIGINAL, false);
    let mut service = FirstSliceService::new(4).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::TwoComplete);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_eq!(proof(snapshot.document()).profiles.len(), 2);
}
#[test]
fn property_compiler_reference_and_packets_survive_durable_reopen() {
    let root = fixture(ORIGINAL, false);
    let state = temporary();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let mut service =
        FirstSliceService::new_durable(4, paths.state_dir(), &Cancellation::new()).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::Complete);
    let selected = proof(
        service
            .loaded_generation_snapshot(generation)
            .unwrap()
            .document(),
    );
    let captured = super::packets(
        service
            .loaded_generation_snapshot(generation)
            .unwrap()
            .document(),
    );
    drop(service);
    let service =
        FirstSliceService::new_durable(4, paths.state_dir(), &Cancellation::new()).unwrap();
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert_eq!(proof(snapshot.document()), selected);
    assert_eq!(super::packets(snapshot.document()), captured);
}

#[test]
fn property_compiler_observation_cannot_relabel_a_native_method_as_a_field() {
    let root = fixture(ORIGINAL, false);
    let path = root.path().join(ORIGINAL.contract);
    let source = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        source.replace(
            "build: (value: number) => number",
            "build(value: number): number",
        ),
    )
    .unwrap();
    let mut service = FirstSliceService::new(4).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::MethodTarget);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert!(
        !snapshot
            .document()
            .extensions
            .iter()
            .any(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
    );
    assert!(
        !snapshot
            .document()
            .provenance
            .iter()
            .any(|p| p.rule.as_deref() == Some(RULE))
    );
}
#[test]
fn property_compiler_certificate_removal_and_parent_changes_retract_the_owned_reference() {
    let root = fixture(ORIGINAL, false);
    let mut service = FirstSliceService::new(4).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::Complete);
    let original = service
        .loaded_generation_snapshot(generation)
        .unwrap()
        .document()
        .clone();
    for remove_capture in [false, true] {
        let mut changed = original.clone();
        changed.extensions.retain(|e| {
            e.namespace != rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE
                && (!remove_capture
                    || e.namespace != rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
        });
        let (document, _) = rootlight_resolve::ResolutionEngine::default()
            .apply_document_bounded(
                changed,
                rootlight_resolve::ResolverFactContext::new(content_hash(
                    b"removed-property-parent",
                )),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(
            !document
                .provenance
                .iter()
                .any(|p| p.rule.as_deref() == Some(RULE))
        );
        assert!(
            document
                .occurrences
                .iter()
                .filter(|o| o.syntax_kind == REFERENCE)
                .all(|o| matches!(o.target, OccurrenceTarget::Unresolved { .. }))
        );
    }
    let mut changed = original;
    let envelope = changed
        .extensions
        .iter_mut()
        .find(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
        .unwrap();
    let mut certificate = decode_typescript_compiler_property_envelope(envelope).unwrap();
    certificate.profiles[0].effective_options = content_hash(b"changed-options");
    *envelope = rootlight_ir::new_typescript_compiler_property_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope.evidence.source.clone().unwrap(),
        &certificate,
        &envelope.evidence.derivation,
    )
    .unwrap();
    let (document, _) = rootlight_resolve::ResolutionEngine::default()
        .apply_document_bounded(
            changed,
            rootlight_resolve::ResolverFactContext::new(content_hash(b"changed-property-options")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(
        !document
            .provenance
            .iter()
            .any(|p| p.rule.as_deref() == Some(RULE))
    );
}

#[test]
fn property_compiler_reference_accepts_real_deep_field_definition_witness() {
    let root = fixture(ORIGINAL, false);
    let state = temporary();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let analyzer = crate::tests::typescript_calls::member_calls::source_project(Arc::clone(&calls));
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        4,
        paths.state_dir(),
        analyzer,
        &cancellation,
    )
    .unwrap();
    service
        .configure_typescript_program_provider(
            Some(Arc::new(Provider::new(ORIGINAL, Mode::Complete))),
            &cancellation,
        )
        .unwrap();
    let index = service
        .index_repository_with_mode(root.path(), crate::FirstSliceIndexMode::Deep, &cancellation)
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(
        index
            .diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(index.generation)
        .unwrap();
    let document = snapshot.document();
    let field = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == ORIGINAL.field)
        .unwrap();
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: field.id })
        })
        .collect::<Vec<_>>();
    let [definition] = definitions.as_slice() else {
        panic!("the Deep Field has one Definition");
    };
    assert_eq!(definition.provenance, field.provenance);
    assert_eq!(
        definition.evidence.source.as_ref(),
        Some(&definition.source)
    );
    assert_ne!(definition.evidence.source, field.evidence.source);
    assert_eq!(definition.enclosing, Some(field.id));
    assert_ne!(
        field.container,
        Some(rootlight_ir::ContainerRef::Entity(field.id))
    );
    let certificate = proof(document);
    assert_eq!(certificate.target, field.id);
    assert_eq!(&certificate.declaration_name, &definition.source);
    assert_eq!(
        field.evidence.source.as_ref(),
        Some(&certificate.declaration)
    );
}

#[test]
fn property_compiler_reference_reprojects_after_an_unrelated_file_edit() {
    let root = fixture(ORIGINAL, false);
    let mut service = FirstSliceService::new(8).unwrap();
    let first = index(&mut service, &root, ORIGINAL, Mode::Complete);
    let initial = proof(
        service
            .loaded_generation_snapshot(first)
            .unwrap()
            .document(),
    );
    let path = root.path().join(ORIGINAL.factory);
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("// unrelated λ😀\n{original}")).unwrap();
    let edited = service
        .index_repository(root.path(), &Cancellation::new())
        .unwrap()
        .generation;
    let edited_snapshot = service.loaded_generation_snapshot(edited).unwrap();
    let actual = proof(edited_snapshot.document());
    assert_eq!(actual.member, initial.member);
    assert_eq!(actual.target, initial.target);
    let mut fresh = FirstSliceService::new(4).unwrap();
    let expected = index(&mut fresh, &root, ORIGINAL, Mode::Complete);
    let fresh_snapshot = fresh.loaded_generation_snapshot(expected).unwrap();
    let expected = proof(fresh_snapshot.document());
    assert_same_written_property(
        edited_snapshot.document(),
        &actual,
        fresh_snapshot.document(),
        &expected,
    );
}
