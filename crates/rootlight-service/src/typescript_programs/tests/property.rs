//! Property source proofs preserve one native member Reference across indexing.
//! Mock packets test custody and retraction; independent fixed-driver Node tests
//! establish actual checker observations without claiming runtime value origins.

use super::*;
use rootlight_ids::GenerationId;
use rootlight_ir::{
    ContainerRef, EntityKind, TypeScriptCompilerProperty,
    decode_typescript_compiler_property_envelope,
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
    DeclaredMethod,
    DeclaredFunction,
    ComputedMember,
    CallableAssignmentField,
    ObjectAssignmentField,
    CompleteMemberSet,
    InconsistentMemberSet,
    ExportMemberSet,
    TwoComplete,
    Legacy,
    Empty,
    MissingSecond,
    WrongFieldKind,
    Disagree,
    Duplicate,
    WrongSpan,
    WrongKind,
    StaleHash,
    Unavailable,
    Cancel,
}
#[derive(Clone, Copy)]
enum FixtureKind {
    Signature,
    ParameterProperty,
    ClassField(&'static str),
}
struct Provider {
    names: Names,
    mode: Mode,
    kind: FixtureKind,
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
            Mode::TwoComplete
                | Mode::MissingSecond
                | Mode::Disagree
                | Mode::WrongFieldKind
                | Mode::CompleteMemberSet
                | Mode::InconsistentMemberSet
        ) {
            profiles.push(json!({"id":"second","config_path":"tsconfig.json","options_overrides":{"noEmit":true,"noLib":true}}));
        }
        Self{names,mode,kind:FixtureKind::Signature,calls:AtomicUsize::new(0),template:serde_json::from_value(json!({
            "schema":"rootlight.typescript_program_request/1","request_id":"property-template",
            "compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},"profiles":profiles,"sources":[],"libraries":[],
            "limits":{"max_lookups":256,"max_output_bytes":65536,"max_program_files":32,"max_programs":2}})).unwrap()}
    }

    fn parameter_property(mode: Mode) -> Self {
        let mut provider = Self::new(PARAMETER_PROPERTY, mode);
        provider.kind = FixtureKind::ParameterProperty;
        provider
    }

    fn class_field(mode: Mode) -> Self {
        Self::named_class_field(CLASS_FIELD.field, CLASS_FIELD_DECLARATION, mode)
    }

    fn named_class_field(field: &'static str, declaration: &'static str, mode: Mode) -> Self {
        let mut provider = Self::new(
            Names {
                field,
                ..CLASS_FIELD
            },
            mode,
        );
        provider.kind = FixtureKind::ClassField(declaration);
        provider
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
        let declaration = match self.kind {
            FixtureKind::ParameterProperty => {
                format!("public readonly {}: number = 1", names.field)
            }
            FixtureKind::ClassField(declaration) => declaration.to_owned(),
            FixtureKind::Signature if matches!(self.mode, Mode::ComputedMember) => {
                "[flag]: (value: number) => number".to_owned()
            }
            FixtureKind::Signature
                if matches!(
                    self.mode,
                    Mode::CallableAssignmentField | Mode::ObjectAssignmentField
                ) =>
            {
                format!("{}.{} = 1", names.receiver, names.field)
            }
            FixtureKind::Signature
                if matches!(
                    self.mode,
                    Mode::MethodTarget | Mode::DeclaredMethod | Mode::DeclaredFunction
                ) =>
            {
                format!("{}(value: number): number", names.field)
            }
            FixtureKind::Signature => format!("{}: (value: number) => number", names.field),
        };
        let target = interval(contract, &declaration);
        let mut target_start = usize::try_from(target["start"].as_u64().unwrap()).unwrap();
        if matches!(self.kind, FixtureKind::ParameterProperty) {
            target_start += "public readonly ".len();
        }
        if matches!(
            self.mode,
            Mode::CallableAssignmentField | Mode::ObjectAssignmentField
        ) {
            target_start += names.receiver.len() + 1;
        }
        let kind = match self.kind {
            FixtureKind::ClassField(_) if !matches!(self.mode, Mode::WrongFieldKind) => {
                if names.receiver == "this" {
                    "property_declaration"
                } else {
                    "instance_property_declaration"
                }
            }
            FixtureKind::ParameterProperty if !matches!(self.mode, Mode::WrongFieldKind) => {
                "parameter_property"
            }
            FixtureKind::Signature
            | FixtureKind::ParameterProperty
            | FixtureKind::ClassField(_) => "property_signature",
        };
        let mut observed = json!({"source":format!("/__rootlight_project__/{}",names.consumer),"access":access_range,
            "receiver":{"start":start,"end":start+names.receiver.len()},"member":{"start":member,"end":member+names.field.len()},
            "name":names.field,"kind":kind,"target":{"path":format!("/__rootlight_project__/{}",names.contract),
                "declaration":target,"name":{"start":target_start,"end":target_start+names.field.len()}}});
        let member_set = matches!(
            self.mode,
            Mode::CompleteMemberSet | Mode::InconsistentMemberSet
        );
        let member_lane = member_set
            || matches!(
                self.mode,
                Mode::DeclaredMethod
                    | Mode::DeclaredFunction
                    | Mode::ComputedMember
                    | Mode::CallableAssignmentField
                    | Mode::ObjectAssignmentField
                    | Mode::ExportMemberSet
            );
        if matches!(self.mode, Mode::ComputedMember) {
            observed["kind"] = json!("computed_member_declaration");
            observed["target"]["name"] = interval(contract, "[flag]");
        } else if matches!(
            self.mode,
            Mode::CallableAssignmentField | Mode::ObjectAssignmentField
        ) {
            observed["kind"] = json!(if matches!(self.mode, Mode::ObjectAssignmentField) {
                "object_assignment_declaration"
            } else {
                "callable_assignment_declaration"
            });
            observed["target"]["assignment_owner"] = interval(contract, names.receiver);
        } else if member_lane {
            observed["kind"] = json!("member_declaration");
            let name = observed["target"]["name"].clone();
            observed["target"]["declaration"] = name;
        }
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
            let mut rows = if matches!(self.mode, Mode::ObjectAssignmentField) {
                Vec::new()
            } else {
                vec![observed.clone()]
            };
            if matches!(
                self.mode,
                Mode::CallableAssignmentField | Mode::ObjectAssignmentField
            ) {
                let mut introduction = observed.clone();
                let access = interval(contract, &access);
                let start = access["start"].as_u64().unwrap();
                introduction["source"] = observed["target"]["path"].clone();
                introduction["access"] = access;
                introduction["receiver"] =
                    json!({"start":start,"end":start + names.receiver.len() as u64});
                introduction["member"] = observed["target"]["name"].clone();
                rows.push(introduction);
            }
            if matches!(self.mode, Mode::ExportMemberSet) {
                let alias = interval(&source(names.factory).text, names.field);
                let name = interval(&source("other.ts").text, "actual");
                rows[0]["alternatives"] = json!([{
                    "path":format!("/__rootlight_project__/{}",names.factory),
                    "declaration":alias.clone(),"name":alias,
                    "export_binding":{"path":"/__rootlight_project__/other.ts","name":name}
                }]);
            } else if member_set && (index == 0 || matches!(self.mode, Mode::CompleteMemberSet)) {
                let other = &source("other.ts").text;
                let name = interval(other, names.field);
                let alternative = json!({"path":"/__rootlight_project__/other.ts",
                    "declaration":name.clone(),"name":name});
                if index == 0 {
                    rows[0]["alternatives"] = json!([alternative]);
                } else {
                    let original = std::mem::replace(&mut rows[0]["target"], alternative);
                    rows[0]["alternatives"] = json!([original]);
                }
            }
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
            if member_lane {
                program["member_bindings"] = json!(rows);
            } else if !matches!(self.mode, Mode::Legacy) {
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
    index_with_provider(service, root, Provider::new(names, mode))
}

fn index_with_provider(
    service: &mut FirstSliceService,
    root: &TempDir,
    provider: Provider,
) -> GenerationId {
    service
        .configure_typescript_program_provider(Some(Arc::new(provider)), &Cancellation::new())
        .unwrap();
    service
        .index_repository(root.path(), &Cancellation::new())
        .unwrap()
        .generation
}
fn proof(document: &NormalizedIrDocument) -> TypeScriptCompilerProperty {
    declaration_proof(document, EntityKind::Field)
}

fn declaration_proof(
    document: &NormalizedIrDocument,
    kind: EntityKind,
) -> TypeScriptCompilerProperty {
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
    assert_eq!(target.kind, kind);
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
        let capture = document
            .extensions
            .iter()
            .find(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE)
            .unwrap();
        let packets = document
            .extensions
            .iter()
            .filter(|e| e.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
            .map(|e| FactRef::Fact(e.id))
            .collect::<BTreeSet<_>>();
        let parents = capture
            .evidence
            .derivation
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        assert_eq!(
            parents,
            packets
                .iter()
                .copied()
                .chain([FactRef::Fact(capture.provenance)])
                .collect()
        );
        let certificate = document
            .extensions
            .iter()
            .find(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
            .unwrap();
        assert!(
            certificate
                .evidence
                .derivation
                .contains(&FactRef::Fact(capture.id))
        );
        assert!(
            certificate
                .evidence
                .derivation
                .iter()
                .all(|parent| !packets.contains(parent))
        );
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
    drop(snapshot);
    let mut declared = FirstSliceService::new(4).unwrap();
    let generation = index(&mut declared, &root, ORIGINAL, Mode::DeclaredMethod);
    let snapshot = declared.loaded_generation_snapshot(generation).unwrap();
    let proof = declaration_proof(snapshot.document(), EntityKind::Method);
    assert_eq!(
        proof.kind,
        rootlight_ir::TypeScriptCompilerPropertyKind::MemberDeclaration
    );
}

#[test]
fn property_compiler_applies_and_retracts_the_complete_declared_member_set() {
    let root = fixture(ORIGINAL, true);
    let factory_path = root.path().join(ORIGINAL.factory);
    let factory = fs::read_to_string(&factory_path).unwrap();
    fs::write(
        factory_path,
        format!(
            "import type {{ Other }} from './other';\n{}",
            factory.replace(": Factory;", ": Factory | Other;")
        ),
    )
    .unwrap();
    let state = temporary();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let mut service =
        FirstSliceService::new_durable(4, paths.state_dir(), &Cancellation::new()).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::CompleteMemberSet);
    assert_eq!(
        service
            .index_repository(root.path(), &Cancellation::new())
            .unwrap()
            .generation,
        generation,
    );
    drop(service);
    let service =
        FirstSliceService::new_durable(4, paths.state_dir(), &Cancellation::new()).unwrap();
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    let envelope = document
        .extensions
        .iter()
        .find(|row| row.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
        .unwrap();
    let certificate = decode_typescript_compiler_property_envelope(envelope).unwrap();
    assert_eq!(certificate.profiles.len(), 2);
    assert_eq!(certificate.alternatives.len(), 1);
    let mut targets = certificate
        .declarations()
        .map(|(id, _, _)| id)
        .collect::<Vec<_>>();
    targets.sort_unstable();
    let site = document
        .occurrences
        .iter()
        .find(|row| {
            row.role == OccurrenceRole::Reference && row.source.span() == certificate.member
        })
        .unwrap();
    assert_eq!(
        site.target,
        OccurrenceTarget::Candidates {
            symbols: targets.clone(),
            total_count: 2,
            completeness: CoverageStatus::Complete,
        }
    );
    let mut edges = document
        .relations
        .iter()
        .filter_map(|row| {
            if row.subject == RelationEndpoint::Occurrence(site.id)
                && row.predicate == RelationPredicate::RefersTo
                && row.evidence.source.as_ref() == Some(&site.source)
                && let RelationEndpoint::Entity(symbol) = row.object
            {
                Some(symbol)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    edges.sort_unstable();
    assert_eq!(edges, targets);
    assert!(!document.relations.iter().any(|row| {
        row.predicate == RelationPredicate::Calls
            && targets
                .iter()
                .any(|id| row.object == RelationEndpoint::Entity(*id))
    }));

    let mut retracted = document.clone();
    retracted.extensions.retain(|row| row.id != envelope.id);
    let engine = rootlight_resolve::ResolutionEngine::new(
        rootlight_resolve::ResolutionLimits::with_work_limit(5, 1).unwrap(),
    );
    let context =
        rootlight_resolve::ResolverFactContext::new(content_hash(b"member-set-retraction"));
    let (retracted, _) = engine
        .apply_document_bounded(retracted, context, &Cancellation::new())
        .unwrap();
    let restored = retracted
        .occurrences
        .iter()
        .find(|row| {
            row.role == OccurrenceRole::Reference && row.source.span() == certificate.member
        })
        .unwrap();
    assert!(matches!(
        restored.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert_eq!(restored.provenance, certificate.native_provenance);
    assert!(
        !retracted
            .relations
            .iter()
            .any(|row| row.subject == RelationEndpoint::Occurrence(site.id))
    );

    let mut disagreement = FirstSliceService::new(4).unwrap();
    let generation = index(
        &mut disagreement,
        &root,
        ORIGINAL,
        Mode::InconsistentMemberSet,
    );
    let snapshot = disagreement.loaded_generation_snapshot(generation).unwrap();
    assert!(
        !snapshot
            .document()
            .extensions
            .iter()
            .any(|row| row.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
    );
}

#[test]
fn property_compiler_retains_the_exact_named_export_route_in_a_member_set() {
    let root = fixture(ORIGINAL, true);
    fs::write(
        root.path().join(ORIGINAL.factory),
        "export { build } from './other';\n",
    )
    .unwrap();
    fs::write(
        root.path().join("other.ts"),
        "const actual = (value: number) => value; export { actual as build };\n",
    )
    .unwrap();
    fs::write(
        root.path().join(ORIGINAL.consumer),
        concat!(
            "import type { Factory } from './contract';\n",
            "declare const factory: Factory | typeof import('./factory');\n",
            "export const result = factory.build(1);\n"
        ),
    )
    .unwrap();
    let mut service = FirstSliceService::new(4).unwrap();
    service.project_analyzer = Some(
        crate::tests::typescript_calls::member_calls::source_project(Arc::new(AtomicUsize::new(0))),
    );
    service
        .configure_typescript_program_provider(
            Some(Arc::new(Provider::new(ORIGINAL, Mode::ExportMemberSet))),
            &Cancellation::new(),
        )
        .unwrap();
    let generation = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &Cancellation::new())
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    let envelope = document
        .extensions
        .iter()
        .find(|row| row.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
        .unwrap();
    let proof = decode_typescript_compiler_property_envelope(envelope).unwrap();
    let [exported] = proof.alternatives.as_slice() else {
        panic!("one declared member and one named export must survive");
    };
    let alias = exported.export_site.as_ref().unwrap();
    let target = document
        .entities
        .iter()
        .find(|row| row.id == exported.target)
        .unwrap();
    assert_eq!(target.canonical_name, "actual");
    assert!(document.occurrences.iter().any(|row| row.source == *alias
        && row.syntax_kind == "typescript.export_name.reference"
        && row.target
            == OccurrenceTarget::Resolved {
                symbol: exported.target
            }));
    let site = document
        .occurrences
        .iter()
        .find(|row| row.role == OccurrenceRole::Reference && row.source.span() == proof.member)
        .unwrap();
    let mut symbols = vec![proof.target, exported.target];
    symbols.sort_unstable();
    assert_eq!(
        site.target,
        OccurrenceTarget::Candidates {
            symbols,
            total_count: 2,
            completeness: CoverageStatus::Complete,
        }
    );
    assert!(document.relations.iter().any(|row| {
        row.subject == RelationEndpoint::Occurrence(site.id)
            && row.predicate == RelationPredicate::RefersTo
            && row.object == RelationEndpoint::Entity(exported.target)
            && row.evidence.source.as_ref() == Some(&site.source)
    }));
    assert!(!document.relations.iter().any(|row| {
        row.predicate == RelationPredicate::Calls
            && row.object == RelationEndpoint::Entity(exported.target)
            && row.evidence.source.as_ref() == Some(&site.source)
    }));
}

#[test]
fn property_compiler_binds_a_computed_field_at_its_bracketed_definition() {
    let root = fixture(ORIGINAL, false);
    let path = root.path().join(ORIGINAL.contract);
    let contract = fs::read_to_string(&path).unwrap();
    let rewritten = format!(
        "const flag = 'build';\n{}",
        contract.replace("build:", "[flag]:")
    );
    fs::write(path, &rewritten).unwrap();
    let mut service = FirstSliceService::new(4).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::ComputedMember);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let proof = declaration_proof(snapshot.document(), EntityKind::Field);
    assert_eq!(
        proof.kind,
        rootlight_ir::TypeScriptCompilerPropertyKind::ComputedMemberDeclaration
    );
    let name = proof.declaration_name.span();
    let start = usize::try_from(name.start_byte()).unwrap();
    let end = usize::try_from(name.end_byte()).unwrap();
    assert_eq!(&rewritten.as_bytes()[start..end], b"[flag]");
}

#[test]
fn property_compiler_selects_an_authored_field_introduced_by_a_callable_assignment() {
    let root = fixture(ORIGINAL, false);
    let contract = "export function factory(value: number) { return value }\nfactory.build = 1;\n";
    fs::write(root.path().join(ORIGINAL.contract), contract).unwrap();
    fs::write(
        root.path().join(ORIGINAL.factory),
        "export { factory as default } from './contract';\n",
    )
    .unwrap();
    fs::write(
        root.path().join(ORIGINAL.consumer),
        "import factory from './factory'; export const value = factory.build;\n",
    )
    .unwrap();
    let mut service = FirstSliceService::new(4).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::CallableAssignmentField);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    let certificates = document
        .extensions
        .iter()
        .filter(|row| row.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
        .map(|row| decode_typescript_compiler_property_envelope(row).unwrap())
        .collect::<Vec<_>>();
    let [first, second] = certificates.as_slice() else {
        panic!("one initializer and one use need separate native certificates");
    };
    assert_eq!(first.target, second.target);
    let proof = certificates
        .iter()
        .find(|row| row.member != row.declaration_name.span())
        .unwrap();
    assert_eq!(
        proof.kind,
        rootlight_ir::TypeScriptCompilerPropertyKind::CallableAssignmentDeclaration
    );
    let field = document
        .entities
        .iter()
        .find(|row| row.id == proof.target)
        .unwrap();
    let Some(ContainerRef::Entity(owner)) = field.container else {
        panic!("source Field must have a callable owner");
    };
    assert!(
        document
            .entities
            .iter()
            .any(|row| row.id == owner && row.kind == EntityKind::Function)
    );
    let owner_span = proof.assignment_owner.as_ref().unwrap().span();
    let written = usize::try_from(owner_span.start_byte()).unwrap()
        ..usize::try_from(owner_span.end_byte()).unwrap();
    assert_eq!(&contract[written], "factory");
    let write = document
        .occurrences
        .iter()
        .find(|row| {
            row.role == OccurrenceRole::Write
                && row.source == proof.declaration_name
                && row.evidence.source.as_ref() == Some(&proof.declaration)
        })
        .unwrap();
    assert_eq!(
        write.target,
        OccurrenceTarget::Resolved {
            symbol: proof.target
        }
    );
    assert!(document.relations.iter().any(|row| {
        row.subject == RelationEndpoint::Occurrence(write.id)
            && row.predicate == RelationPredicate::Writes
            && row.object == RelationEndpoint::Entity(proof.target)
            && row.evidence.source == write.evidence.source
    }));
}

#[test]
fn property_compiler_links_a_written_assignment_on_a_fresh_const_object() {
    let root = fixture(ORIGINAL, false);
    let contract = "export const factory: any = {};\nfactory.build = 1;\n";
    fs::write(root.path().join(ORIGINAL.contract), contract).unwrap();
    fs::write(
        root.path().join(ORIGINAL.factory),
        "export { factory as default } from './contract';\n",
    )
    .unwrap();
    fs::write(
        root.path().join(ORIGINAL.consumer),
        "import factory from './factory'; export const value = factory.build;\n",
    )
    .unwrap();
    let mut service = FirstSliceService::new(4).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::ObjectAssignmentField);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    let certificates = document
        .extensions
        .iter()
        .filter(|row| row.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
        .map(|row| decode_typescript_compiler_property_envelope(row).unwrap())
        .collect::<Vec<_>>();
    let [proof] = certificates.as_slice() else {
        panic!("one authored assignment must establish one property declaration");
    };
    assert_eq!(
        proof.kind,
        rootlight_ir::TypeScriptCompilerPropertyKind::ObjectAssignmentDeclaration
    );
    assert_eq!(proof.member, proof.declaration_name.span());
    let field = document
        .entities
        .iter()
        .find(|row| row.id == proof.target)
        .unwrap();
    let Some(ContainerRef::Entity(owner)) = field.container else {
        panic!("the assigned Field belongs to the written object binding");
    };
    assert!(
        document
            .entities
            .iter()
            .any(|row| row.id == owner && row.kind == EntityKind::Variable)
    );
    for (role, predicate) in [
        (OccurrenceRole::Reference, RelationPredicate::RefersTo),
        (OccurrenceRole::Write, RelationPredicate::Writes),
    ] {
        let site = document
            .occurrences
            .iter()
            .find(|site| site.role == role && site.source == proof.declaration_name)
            .unwrap();
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved {
                symbol: proof.target
            }
        );
        assert!(document.relations.iter().any(|edge| {
            edge.subject == RelationEndpoint::Occurrence(site.id)
                && edge.predicate == predicate
                && edge.object == RelationEndpoint::Entity(proof.target)
                && edge.evidence.source == site.evidence.source
        }));
    }
}

#[test]
fn property_compiler_binds_a_function_declaration_without_a_call_target() {
    let root = fixture(ORIGINAL, false);
    let path = root.path().join(ORIGINAL.contract);
    let mut contract = fs::read_to_string(&path).unwrap();
    contract.push_str("export declare function build(value: number): number;\n");
    fs::write(path, contract).unwrap();
    let mut service = FirstSliceService::new(4).unwrap();
    let generation = index(&mut service, &root, ORIGINAL, Mode::DeclaredFunction);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let proof = declaration_proof(snapshot.document(), EntityKind::Function);
    assert_eq!(
        proof.kind,
        rootlight_ir::TypeScriptCompilerPropertyKind::MemberDeclaration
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
                    || !matches!(
                        e.namespace.as_str(),
                        rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE
                            | rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE
                    ))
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
    let mut changed = original.clone();
    let anchor = changed
        .extensions
        .iter_mut()
        .find(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE)
        .unwrap();
    anchor.payload = r#"{"altered":true}"#.to_owned();
    let (document, _) = rootlight_resolve::ResolutionEngine::default()
        .apply_document_bounded(
            changed,
            rootlight_resolve::ResolverFactContext::new(content_hash(b"changed-property-capture")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(
        document
            .occurrences
            .iter()
            .filter(|o| o.syntax_kind == REFERENCE)
            .all(|o| matches!(o.target, OccurrenceTarget::Unresolved { .. }))
    );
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

const PARAMETER_PROPERTY: Names = Names {
    receiver: "holder",
    field: "badge",
    ..ORIGINAL
};
const PARAMETER_PROPERTY_DECLARATION: &str = "public readonly badge: number = 1";
const PARAMETER_PROPERTY_DEFINITION: &str = "typescript.parameter_property_field.definition";
const PARAMETER_PROPERTY_CONSUMER: &str = "// λ😀\nimport type { Holder } from './contract';\ndeclare const holder: Holder;\nexport const reading = holder.badge;\n";
const PARAMETER_PROPERTY_CONTRACT: &str = "// λ😀\nexport class Holder { constructor(public readonly badge: number = 1) { const local = badge; } }\n";

fn parameter_property_fixture() -> TempDir {
    let root = temporary();
    fs::write(
        root.path().join("tsconfig.json"),
        serde_json::to_vec(&json!({
            "compilerOptions": {"noEmit": true, "noLib": true},
            "files": [PARAMETER_PROPERTY.consumer, PARAMETER_PROPERTY.contract]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        root.path().join(PARAMETER_PROPERTY.consumer),
        PARAMETER_PROPERTY_CONSUMER,
    )
    .unwrap();
    fs::write(
        root.path().join(PARAMETER_PROPERTY.contract),
        PARAMETER_PROPERTY_CONTRACT,
    )
    .unwrap();
    root
}

fn parameter_property_definitions(
    document: &NormalizedIrDocument,
    contract: &str,
) -> (rootlight_ids::SymbolId, rootlight_ids::SymbolId) {
    use rootlight_ir::{ContainerRef, SourceSpan};

    let file = document
        .files
        .iter()
        .find(|file| file.path == PARAMETER_PROPERTY.contract)
        .unwrap();
    let formal = contract.find(PARAMETER_PROPERTY_DECLARATION).unwrap();
    let span = |start: usize, end: usize| {
        SourceSpan::new(
            file.id,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
        .unwrap()
    };
    let name = formal + "public readonly ".len();
    let name = span(name, name + PARAMETER_PROPERTY.field.len());
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == name)
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 2);
    let entity = |id| {
        document
            .entities
            .iter()
            .find(|entity| entity.id == id)
            .unwrap()
    };
    let check_facet = |label, kind, expected_span| {
        let site = definitions
            .iter()
            .find(|site| site.syntax_kind == label)
            .unwrap();
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("each authored Definition resolves to its own facet");
        };
        let record = entity(symbol);
        assert_eq!(record.kind, kind);
        assert_eq!(record.canonical_name, PARAMETER_PROPERTY.field);
        assert_eq!(
            record.evidence.source.as_ref().unwrap().span(),
            expected_span
        );
        assert_eq!(site.evidence.source, record.evidence.source);
        let Some(ContainerRef::Entity(owner)) = record.container else {
            panic!("the authored facet retains its direct owner");
        };
        assert_eq!(site.enclosing, Some(owner));
        (record.id, entity(owner))
    };
    let (field, class) = check_facet(
        PARAMETER_PROPERTY_DEFINITION,
        EntityKind::Field,
        span(formal, formal + PARAMETER_PROPERTY_DECLARATION.len()),
    );
    let (parameter, constructor) = check_facet(
        "typescript.identifier.definition",
        EntityKind::Parameter,
        name,
    );
    assert_ne!(field, parameter);
    assert_eq!(
        (class.kind, class.canonical_name.as_str()),
        (EntityKind::Class, "Holder")
    );
    assert_eq!(
        (constructor.kind, constructor.canonical_name.as_str()),
        (EntityKind::Method, "constructor")
    );
    assert_eq!(constructor.container, Some(ContainerRef::Entity(class.id)));
    (field, parameter)
}

#[test]
fn parameter_property_compiler_reference_selects_the_field_and_preserves_the_parameter() {
    let root = parameter_property_fixture();
    let mut service = FirstSliceService::new(8).unwrap();
    let first = index_with_provider(
        &mut service,
        &root,
        Provider::parameter_property(Mode::TwoComplete),
    );
    let check = |service: &FirstSliceService, generation, contract: &str| {
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let (field, parameter) = parameter_property_definitions(document, contract);
        let selected = proof(document);
        assert_eq!(
            selected.kind,
            rootlight_ir::TypeScriptCompilerPropertyKind::ParameterProperty
        );
        assert_eq!(
            selected
                .profiles
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        let consumer = document
            .files
            .iter()
            .find(|file| file.path == PARAMETER_PROPERTY.consumer)
            .unwrap();
        assert_eq!(selected.member.file(), consumer.id);
        assert_eq!(selected.receiver.file(), consumer.id);
        assert_eq!(
            (
                selected.receiver.start_byte(),
                selected.receiver.end_byte(),
                selected.member.start_byte(),
                selected.member.end_byte()
            ),
            (105, 111, 112, 117)
        );
        assert_eq!(selected.target, field);
        assert_ne!(selected.target, parameter);
        let reference = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference && site.source.span() == selected.member
            })
            .unwrap();
        let mut refers_to = document.relations.iter().filter(|edge| {
            edge.subject == RelationEndpoint::Occurrence(reference.id)
                && edge.predicate == RelationPredicate::RefersTo
        });
        let edge = refers_to.next().unwrap();
        assert!(refers_to.next().is_none());
        assert_eq!(edge.object, RelationEndpoint::Entity(field));
        assert_eq!(edge.provenance, reference.provenance);
        assert!(!document.relations.iter().any(|edge| matches!(
            edge.predicate,
            RelationPredicate::Calls | RelationPredicate::DispatchCandidate
        )));
        assert!(
            !document
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Write)
        );
        selected
    };
    let original = check(&service, first, PARAMETER_PROPERTY_CONTRACT);
    let path = root.path().join(PARAMETER_PROPERTY.contract);
    let prefix = "// moved λ😀\n";
    let edited_source = format!("{prefix}{PARAMETER_PROPERTY_CONTRACT}");
    fs::write(&path, &edited_source).unwrap();
    let edited = service
        .index_repository(root.path(), &Cancellation::new())
        .unwrap()
        .generation;
    assert_ne!(edited, first);
    let changed = check(&service, edited, &edited_source);
    assert_eq!(changed.target, original.target);
    assert_eq!(changed.member, original.member);
    assert_eq!(
        changed.declaration.span().start_byte(),
        original.declaration.span().start_byte() + u64::try_from(prefix.len()).unwrap()
    );
    fs::write(path, PARAMETER_PROPERTY_CONTRACT).unwrap();
    let restored = service
        .index_repository(root.path(), &Cancellation::new())
        .unwrap()
        .generation;
    assert_ne!(restored, edited);
    let restored = check(&service, restored, PARAMETER_PROPERTY_CONTRACT);
    assert_eq!(restored.target, original.target);
    assert_eq!(restored.member, original.member);
    assert_eq!(restored.declaration.span(), original.declaration.span());
}

#[test]
fn parameter_property_compiler_reference_requires_every_program_to_attest_the_field_kind() {
    for mode in [Mode::MissingSecond, Mode::WrongFieldKind] {
        let root = parameter_property_fixture();
        let mut service = FirstSliceService::new(4).unwrap();
        let generation =
            index_with_provider(&mut service, &root, Provider::parameter_property(mode));
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        parameter_property_definitions(document, PARAMETER_PROPERTY_CONTRACT);
        assert!(
            !document
                .extensions
                .iter()
                .any(|row| row.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE)
        );
        assert!(
            !document
                .provenance
                .iter()
                .any(|producer| producer.rule.as_deref() == Some(RULE))
        );
        let mut references = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.syntax_kind == REFERENCE);
        let reference = references.next().unwrap();
        assert!(references.next().is_none());
        assert!(matches!(
            reference.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(reference.id))
        );
    }
}

const CLASS_FIELD: Names = Names {
    consumer: ORIGINAL.contract,
    receiver: "this",
    field: "badge",
    ..ORIGINAL
};
const CLASS_FIELD_DECLARATION: &str = "badge: number = 1";
const CLASS_FIELD_SOURCE: &str = "// λ😀\nexport class Holder {\n  badge: number = 1;\n  assign(next: number) { this.badge = next; }\n}\n";
const CLASS_FIELD_OUTSIDE: &str = "// λ😀\nexport class Holder { badge: number = 1; }\nexport function assign(this: Holder, next: number) { this.badge = next; }\n";
const CLASS_FIELD_COMPOUND_OUTSIDE: &str = "// λ😀\nexport class Holder { badge: number = 1; }\nexport function assign(this: Holder, next: number) { this.badge += next; }\n";

fn class_field_fixture(source: &str) -> TempDir {
    let root = temporary();
    fs::write(
        root.path().join("tsconfig.json"),
        serde_json::to_vec(&json!({
            "compilerOptions": {"noEmit": true, "noLib": true},
            "files": [CLASS_FIELD.consumer]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(root.path().join(CLASS_FIELD.consumer), source).unwrap();
    root
}

#[test]
fn class_field_compiler_assignment_selects_the_written_slot_and_preserves_the_parser_gap() {
    let root = class_field_fixture(CLASS_FIELD_SOURCE);
    let mut service = FirstSliceService::new(4).unwrap();
    let generation = index_with_provider(
        &mut service,
        &root,
        Provider::class_field(Mode::TwoComplete),
    );
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    let selected = proof(document);
    assert_eq!(
        selected.kind,
        rootlight_ir::TypeScriptCompilerPropertyKind::PropertyDeclaration
    );
    assert_eq!(selected.profiles.len(), 2);
    let field = document
        .entities
        .iter()
        .find(|entity| entity.id == selected.target)
        .unwrap();
    let Some(ContainerRef::Entity(owner)) = field.container else {
        panic!("the Field retains its direct Class owner");
    };
    let class = document
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(
        (class.kind, class.canonical_name.as_str()),
        (EntityKind::Class, "Holder")
    );
    let declaration = selected.declaration.span();
    let start = CLASS_FIELD_SOURCE.find(CLASS_FIELD_DECLARATION).unwrap();
    assert_eq!(declaration.start_byte(), u64::try_from(start).unwrap());
    assert_eq!(
        declaration.end_byte(),
        u64::try_from(start + CLASS_FIELD_DECLARATION.len()).unwrap()
    );
    assert_eq!(declaration.file(), selected.member.file());
    let mut writes = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Write && site.source.span() == selected.member);
    let write = writes.next().unwrap();
    assert!(writes.next().is_none());
    assert_eq!(
        write.syntax_kind,
        "typescript.unproved_member_assign_write.reference"
    );
    assert_eq!(
        write.target,
        OccurrenceTarget::Resolved {
            symbol: selected.target,
        }
    );
    let operation = write.evidence.source.as_ref().unwrap();
    let assignment = "this.badge = next";
    let start = CLASS_FIELD_SOURCE.find(assignment).unwrap();
    assert_eq!(operation.span().start_byte(), u64::try_from(start).unwrap());
    assert_eq!(
        operation.span().end_byte(),
        u64::try_from(start + assignment.len()).unwrap()
    );
    let gap = document
        .skipped_regions
        .iter()
        .find(|gap| {
            gap.source == write.source
                && gap.evidence.source.as_ref() == Some(operation)
                && gap.detail == "ecmascript-member-effect-binding-and-legality-unavailable"
        })
        .expect("the native assignment gap is retained");
    let producer = document
        .provenance
        .iter()
        .find(|producer| producer.id == write.provenance)
        .unwrap();
    assert!(
        producer
            .derivation_parents
            .contains(&FactRef::Fact(gap.provenance))
    );
    let mut edges = document.relations.iter().filter(|edge| {
        edge.subject == RelationEndpoint::Occurrence(write.id)
            || edge.object == RelationEndpoint::Occurrence(write.id)
    });
    let edge = edges.next().unwrap();
    assert!(edges.next().is_none());
    assert_eq!(edge.predicate, RelationPredicate::Writes);
    assert_eq!(edge.object, RelationEndpoint::Entity(selected.target));
    assert_eq!(edge.evidence.source.as_ref(), Some(operation));
    assert_eq!(edge.provenance, write.provenance);
    assert!(!document.occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::Read && occurrence.source == write.source
    }));

    let context = rootlight_resolve::ResolverFactContext::new(producer.binary_digest);
    let limits = rootlight_resolve::ResolutionLimits::default();
    let engine = rootlight_resolve::ResolutionEngine::new(limits);
    let cancellation = Cancellation::new();
    let (reapplied, estimate) = engine
        .apply_document_bounded(document.clone(), context, &cancellation)
        .unwrap();
    assert!(estimate.fits());
    assert_eq!(
        reapplied
            .occurrences
            .iter()
            .find(|site| site.id == write.id),
        Some(write)
    );
    assert!(reapplied.relations.iter().any(|row| row.id == edge.id));

    let previous_work = estimate.required.checked_sub(1).unwrap();
    let constrained = rootlight_resolve::ResolutionEngine::new(
        rootlight_resolve::ResolutionLimits::with_work_limit(
            limits.candidate_limit(),
            previous_work,
        )
        .unwrap(),
    );
    let (bounded, outstanding) = constrained
        .apply_document_bounded(document.clone(), context, &cancellation)
        .unwrap();
    assert!(!outstanding.fits());
    assert_eq!(proof(&bounded).target, selected.target);
    for before in document
        .occurrences
        .iter()
        .filter(|site| site.id != write.id)
    {
        assert!(bounded.occurrences.iter().any(|after| {
            after.source == before.source
                && after.role == before.role
                && after.syntax_kind == before.syntax_kind
                && after.enclosing == before.enclosing
                && after.target == before.target
        }));
    }
    let mut native = write.clone();
    native.target = OccurrenceTarget::Unresolved {
        text_hash: native.syntactic_text_hash,
    };
    native.provenance = gap.provenance;
    native.id = rootlight_ir::derive_occurrence_record_id(&native).unwrap();
    assert!(bounded.occurrences.contains(&native));
    assert!(bounded.skipped_regions.contains(gap));
    assert!(!bounded.relations.iter().any(|row| {
        row.predicate == RelationPredicate::Writes
            && row.subject == RelationEndpoint::Occurrence(native.id)
    }));

    let mut without_gap = document.clone();
    without_gap.skipped_regions.retain(|row| row.id != gap.id);
    let (no_witness, _) = engine
        .apply_document_bounded(without_gap, context, &cancellation)
        .unwrap();
    assert_eq!(proof(&no_witness).target, selected.target);
    assert!(no_witness.occurrences.contains(&native));
    assert!(!no_witness.relations.iter().any(|row| row.id == edge.id));

    let mut removed = document.clone();
    removed
        .extensions
        .retain(|row| row.namespace != rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE);
    let constrained = rootlight_resolve::ResolutionEngine::new(
        rootlight_resolve::ResolutionLimits::with_work_limit(limits.candidate_limit(), 1).unwrap(),
    );
    let (retracted, _) = constrained
        .apply_document_bounded(removed, context, &cancellation)
        .unwrap();
    assert!(retracted.occurrences.contains(&native));
    assert!(retracted.skipped_regions.contains(gap));
    assert!(!retracted.relations.iter().any(|row| row.id == edge.id));
}

#[test]
fn class_field_compiler_compound_effects_select_the_same_written_slot() {
    let source = r#"// λ😀
export class Holder {
  text: string = '';
  count = 0;
  update(rhs: string) {
    this.text += rhs;
    this.count++;
  }
}
"#;
    for (name, declaration, operation, read_label, write_label) in [
        (
            "text",
            "text: string = ''",
            "this.text += rhs",
            "typescript.unproved_member_add_read.reference",
            "typescript.unproved_member_add_write.reference",
        ),
        (
            "count",
            "count = 0",
            "this.count++",
            "typescript.unproved_member_postfix_increment_read.reference",
            "typescript.unproved_member_postfix_increment_write.reference",
        ),
    ] {
        let root = class_field_fixture(source);
        let mut service = FirstSliceService::new(4).unwrap();
        let generation = index_with_provider(
            &mut service,
            &root,
            Provider::named_class_field(name, declaration, Mode::TwoComplete),
        );
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let selected = proof(document);
        assert_eq!(
            selected.kind,
            rootlight_ir::TypeScriptCompilerPropertyKind::PropertyDeclaration
        );
        assert_eq!(selected.profiles.len(), 2);

        let field = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == name)
            .expect("the authored instance Field exists");
        let Some(ContainerRef::Entity(owner)) = field.container else {
            panic!("expected Field of the lexical Class");
        };
        assert!(document.entities.iter().any(|entity| {
            entity.id == owner
                && entity.kind == EntityKind::Class
                && entity.canonical_name == "Holder"
        }));
        assert_eq!(selected.target, field.id);
        let field_start = source.find(declaration).unwrap();
        assert_eq!(
            (
                selected.declaration.span().start_byte(),
                selected.declaration.span().end_byte(),
            ),
            (
                u64::try_from(field_start).unwrap(),
                u64::try_from(field_start + declaration.len()).unwrap(),
            )
        );
        let target = OccurrenceTarget::Resolved { symbol: field.id };
        assert!(document.occurrences.iter().any(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntax_kind == "typescript.property_identifier.definition"
                && site.source == selected.declaration_name
                && site.target == target
        }));

        let start = source.find(operation).unwrap();
        let name_start = start + "this.".len();
        assert_eq!(
            (selected.member.start_byte(), selected.member.end_byte()),
            (
                u64::try_from(name_start).unwrap(),
                u64::try_from(name_start + name.len()).unwrap(),
            )
        );
        let rows = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == selected.member)
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 3, "{operation}: exact native role inventory");
        let at = |role| rows.iter().copied().find(|site| site.role == role).unwrap();
        let reference = at(OccurrenceRole::Reference);
        let read = at(OccurrenceRole::Read);
        let write = at(OccurrenceRole::Write);
        assert_eq!(reference.syntax_kind, REFERENCE);
        assert_eq!(reference.target, target);
        assert_eq!(read.syntax_kind, read_label);
        assert_eq!(write.syntax_kind, write_label);
        assert_eq!(read.evidence, write.evidence);
        assert_eq!(read.source, reference.source);
        assert_eq!(write.source, reference.source);
        let full = read.evidence.source.as_ref().unwrap();
        assert_eq!(
            (full.span().start_byte(), full.span().end_byte()),
            (
                u64::try_from(start).unwrap(),
                u64::try_from(start + operation.len()).unwrap(),
            )
        );
        assert_eq!(full.span().file(), selected.member.file());
        let mut gaps = document.skipped_regions.iter().filter(|gap| {
            gap.source == reference.source
                && gap.evidence == read.evidence
                && gap.domain == rootlight_ir::FactDomain::Relations
                && gap.reason == rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                && gap.detail == "ecmascript-member-effect-binding-and-legality-unavailable"
        });
        let gap = gaps
            .next()
            .expect("one native full-operation gap is retained");
        assert!(gaps.next().is_none());

        for (effect, predicate) in [
            (read, RelationPredicate::Reads),
            (write, RelationPredicate::Writes),
        ] {
            assert_eq!(effect.enclosing, reference.enclosing);
            assert_eq!(
                effect.target, target,
                "{operation}: existing {:?} should select the exact instance Field",
                effect.role
            );
            let producer = document
                .provenance
                .iter()
                .find(|producer| producer.id == effect.provenance)
                .unwrap();
            assert!(
                producer
                    .derivation_parents
                    .contains(&FactRef::Fact(gap.provenance))
            );
            let endpoint = RelationEndpoint::Occurrence(effect.id);
            let mut edges = document
                .relations
                .iter()
                .filter(|edge| edge.subject == endpoint || edge.object == endpoint);
            let edge = edges.next().expect("one source-static effect edge");
            assert!(edges.next().is_none());
            assert_eq!(edge.subject, endpoint);
            assert_eq!(edge.predicate, predicate);
            assert_eq!(edge.object, RelationEndpoint::Entity(field.id));
            assert_eq!(edge.evidence.source.as_ref(), Some(full));
            assert_eq!(edge.provenance, effect.provenance);
        }
    }
}

#[test]
fn compiler_typed_instance_effects_preserve_native_owners_and_require_all_programs() {
    let root = temporary();
    fs::write(
        root.path().join("tsconfig.json"),
        r#"{"files":["holder.ts","consumer.ts"],"compilerOptions":{"noEmit":true,"noLib":true}}"#,
    )
    .unwrap();
    fs::write(
        root.path().join("holder.ts"),
        "export class Holder { badge: number = 1; }",
    )
    .unwrap();

    let callback = r#"import { Holder } from './holder';
declare function register(callback: () => void): void;
register(() => {
    const holder = new Holder();
    holder.badge = 2;
});
"#;
    let ordinary = "import { Holder } from './holder'; export function update(holder: Holder)";
    let postfix = format!("{ordinary} {{ holder.badge++; }}");
    let prefix = format!("{ordinary} {{ ++holder.badge; }}");
    for (consumer, operation, mode, select_effects) in [
        (callback, "holder.badge = 2", Mode::TwoComplete, true),
        (&postfix, "holder.badge++", Mode::TwoComplete, true),
        (&prefix, "++holder.badge", Mode::TwoComplete, false),
        (callback, "holder.badge = 2", Mode::MissingSecond, false),
    ] {
        fs::write(root.path().join("consumer.ts"), consumer).unwrap();
        let mut provider = Provider::class_field(mode);
        provider.names = Names {
            consumer: "consumer.ts",
            contract: "holder.ts",
            receiver: "holder",
            ..provider.names
        };
        let mut service = FirstSliceService::new_with_storage(
            4,
            MAX_RETAINED_SOURCE_BYTES,
            None,
            Some(Arc::new(super::umd::Project)),
        )
        .unwrap();
        let cancellation = Cancellation::new();
        service
            .configure_typescript_program_provider(Some(Arc::new(provider)), &cancellation)
            .unwrap();
        let receipt = service
            .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        assert!(
            receipt
                .diagnostics
                .iter()
                .all(|row| !row.code.ends_with("-fallback")),
            "TypeScript project analysis must complete without fallback"
        );
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let field = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "badge")
            .expect("the native Class Field exists");
        let consumer_file = document
            .files
            .iter()
            .find(|file| file.path.as_str() == "consumer.ts")
            .expect("the exact consumer file exists")
            .id;
        let anchor = u64::try_from(consumer.find("badge").unwrap()).unwrap();
        let mut sites = document.occurrences.iter().filter(|site| {
            site.file == consumer_file
                && site.source.span().start_byte() == anchor
                && site.source.span().end_byte() == anchor + 5
        });
        let reference = sites
            .clone()
            .find(|site| site.role == OccurrenceRole::Reference && site.syntax_kind == REFERENCE)
            .expect("the exact native member Reference exists");
        let write = sites
            .clone()
            .find(|site| site.role == OccurrenceRole::Write)
            .expect("the exact native Write exists");
        if consumer == callback {
            let owner = |site: &OccurrenceRecord| {
                document
                    .entities
                    .iter()
                    .find(|entity| Some(entity.id) == site.enclosing)
                    .expect("the native enclosure is retained")
            };
            assert_eq!(owner(reference).kind, EntityKind::Namespace);
            assert_eq!(owner(write).kind, EntityKind::Module);
            assert_ne!(reference.enclosing, write.enclosing);
        }
        let resolved = OccurrenceTarget::Resolved { symbol: field.id };
        let unresolved = OccurrenceTarget::Unresolved {
            text_hash: reference.syntactic_text_hash,
        };
        let check_target = |site: &OccurrenceRecord, predicate, selected| {
            let endpoint = RelationEndpoint::Occurrence(site.id);
            let mut edges = document
                .relations
                .iter()
                .filter(|edge| edge.subject == endpoint || edge.object == endpoint);
            if selected {
                assert_eq!(
                    site.target, resolved,
                    "native {:?} target for {operation}",
                    site.role
                );
                let edge = edges.next().expect("the selected native role has one edge");
                assert_eq!(edge.subject, endpoint);
                assert_eq!(edge.predicate, predicate);
                assert_eq!(edge.object, RelationEndpoint::Entity(field.id));
                assert_eq!(edge.provenance, site.provenance);
                assert_eq!(edge.evidence.source, site.evidence.source);
            } else {
                assert_eq!(site.target, unresolved);
            }
            assert!(edges.next().is_none());
        };
        let reference_selected = matches!(mode, Mode::TwoComplete);
        if reference_selected {
            let certificate = proof(document);
            assert_eq!(
                certificate.kind,
                rootlight_ir::TypeScriptCompilerPropertyKind::InstancePropertyDeclaration
            );
            assert_eq!(certificate.target, field.id);
            assert_eq!(certificate.profiles.len(), 2);
            assert_ne!(
                certificate.member.file(),
                certificate.declaration.span().file()
            );
        }
        check_target(reference, RelationPredicate::RefersTo, reference_selected);
        check_target(write, RelationPredicate::Writes, select_effects);
        let full = write.evidence.source.as_ref().unwrap();
        let operation_start = consumer.find(operation).unwrap();
        assert_eq!(
            (full.span().start_byte(), full.span().end_byte()),
            (
                u64::try_from(operation_start).unwrap(),
                u64::try_from(operation_start + operation.len()).unwrap()
            )
        );
        let gap = document
            .skipped_regions
            .iter()
            .find(|gap| {
                gap.source == write.source
                    && gap.evidence.source.as_ref() == Some(full)
                    && gap.detail == "ecmascript-member-effect-binding-and-legality-unavailable"
            })
            .expect("the original operation gap is retained");
        if select_effects {
            let producer = document
                .provenance
                .iter()
                .find(|producer| producer.id == write.provenance)
                .unwrap();
            assert!(
                producer
                    .derivation_parents
                    .contains(&FactRef::Fact(gap.provenance))
            );
            if consumer == callback {
                let mut foreign_module = document.clone();
                let owner = foreign_module
                    .entities
                    .iter_mut()
                    .find(|entity| Some(entity.id) == write.enclosing)
                    .unwrap();
                // A current parser from the same file cannot certify the
                // Project Module even though it owns the native Write and gap.
                assert_ne!(owner.provenance, gap.provenance);
                owner.provenance = gap.provenance;
                let context = rootlight_resolve::ResolverFactContext::new(producer.binary_digest);
                let (rechecked, estimate) = rootlight_resolve::ResolutionEngine::new(
                    rootlight_resolve::ResolutionLimits::default(),
                )
                .apply_document_bounded(foreign_module, context, &Cancellation::new())
                .unwrap();
                assert!(estimate.fits());
                assert!(rechecked.occurrences.iter().any(|site| {
                    site.source == reference.source
                        && site.role == OccurrenceRole::Reference
                        && site.target == resolved
                }));
                let mut native_write = write.clone();
                native_write.provenance = gap.provenance;
                native_write.target = unresolved.clone();
                native_write.id = rootlight_ir::derive_occurrence_record_id(&native_write).unwrap();
                assert!(rechecked.occurrences.contains(&native_write));
                assert!(rechecked.skipped_regions.contains(gap));
                assert!(rechecked.relations.iter().all(|edge| {
                    edge.subject != RelationEndpoint::Occurrence(native_write.id)
                        && edge.object != RelationEndpoint::Occurrence(native_write.id)
                }));
            }
        } else {
            assert_eq!(write.provenance, gap.provenance);
        }
        let read = sites.find(|site| site.role == OccurrenceRole::Read);
        if consumer == callback {
            assert!(read.is_none());
        } else {
            let read = read.expect("the native update includes the Read role");
            assert_eq!(read.provenance, write.provenance);
            assert_eq!(read.enclosing, write.enclosing);
            assert_eq!(read.evidence, write.evidence);
            check_target(read, RelationPredicate::Reads, select_effects);
        }
    }
}

#[test]
fn class_field_compiler_reference_requires_the_containing_class_and_every_program() {
    for (source, mode) in [
        (CLASS_FIELD_SOURCE, Mode::MissingSecond),
        (CLASS_FIELD_SOURCE, Mode::WrongFieldKind),
        (CLASS_FIELD_OUTSIDE, Mode::TwoComplete),
        (CLASS_FIELD_COMPOUND_OUTSIDE, Mode::TwoComplete),
    ] {
        let root = class_field_fixture(source);
        let mut service = FirstSliceService::new(4).unwrap();
        let generation = index_with_provider(&mut service, &root, Provider::class_field(mode));
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        assert!(
            !document.extensions.iter().any(|row| {
                row.namespace == rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE
            })
        );
        let mut references = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.syntax_kind == REFERENCE);
        let reference = references.next().unwrap();
        assert!(references.next().is_none());
        assert!(matches!(
            reference.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        let write = document
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::Write && site.source == reference.source)
            .unwrap();
        assert!(matches!(write.target, OccurrenceTarget::Unresolved { .. }));
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Writes
                && edge.subject == RelationEndpoint::Occurrence(write.id)
        }));
        if source == CLASS_FIELD_COMPOUND_OUTSIDE {
            let read = document
                .occurrences
                .iter()
                .find(|site| site.role == OccurrenceRole::Read && site.source == reference.source)
                .unwrap();
            assert_eq!(read.evidence, write.evidence);
            assert!(matches!(read.target, OccurrenceTarget::Unresolved { .. }));
            assert!(!document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Reads
                    && edge.subject == RelationEndpoint::Occurrence(read.id)
            }));
        }
    }
}
