//! UMD selections refine the written TypeUse across Deep Project partitions.
//! Real Tree-sitter Project donors supply the source facts. The deterministic
//! compiler response tests service admission and withdrawal over those facts.

use super::*;
use rootlight_ids::GenerationId;
use rootlight_ir::{ContainerRef, EntityKind, EntityRecord, OccurrenceRecord};

const CONSUMER_PATH: &str = "consumer.ts";
const PROVIDER_PATH: &str = "provider.d.ts";
const CONSUMER: &str = "// λ🧭\nexport {};\nconst observed: External.Label = 'value';\nconst runtime = new External();\n";
const NAMESPACE: &str = "declare namespace Local { export type Label = string; }";
const DEFINITION: &str = "export type Label = string;";
const ASSIGNMENT: &str = "export = Local;";
const GLOBAL_ALIAS: &str = "export as namespace External;";
const EDITED_ALIAS: &str = "export as namespace ExternaL;";
const PROVIDER_SOURCE: &str = "declare namespace Local { export type Label = string; }\n\
    declare class Local {}\nexport = Local;\nexport as namespace External;\n";
const PROJECT_PRODUCER: &str = "rootlight-project-semantics";
const TYPE_MEMBER: &str = "typescript.type_member_name.reference";
const TYPE_QUALIFIER: &str = "typescript.type_namespace_root.reference";

struct Project;

impl FirstSliceProjectAnalyzer for Project {
    fn provider_identity(&self) -> ContentHash {
        crate::tests::typescript_computed_methods::source_project().provider_identity()
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        let analyzer = crate::tests::typescript_computed_methods::source_project_with_producer(
            PROJECT_PRODUCER,
        );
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

struct Provider {
    template: TypeScriptProgramRequest,
    second_observes: bool,
}

impl Provider {
    fn new(second_observes: bool) -> Self {
        let profiles = ["first", "second"].map(|id| {
            json!({
                "id": id, "config_path": "tsconfig.json",
                "options_overrides": {"noEmit": true, "noLib": true},
            })
        });
        Self {
            template: serde_json::from_value(json!({
                "schema": "rootlight.typescript_program_request/1",
                "request_id": "umd-service-fixture",
                "compiler": {"version": "4.9.5", "bundle_digest": "ab".repeat(32)},
                "profiles": profiles, "sources": [], "libraries": [],
                "limits": {"max_lookups": 32, "max_output_bytes": 65536,
                    "max_program_files": 8, "max_programs": 2},
            }))
            .unwrap(),
            second_observes,
        }
    }
}

fn declaration(text: &str, statement: &str, name: &str) -> serde_json::Value {
    let start = text.find(statement).unwrap();
    let name_start = start + statement.find(name).unwrap();
    json!({
        "declaration": {"start": start, "end": start + statement.len()},
        "name": {"start": name_start, "end": name_start + name.len()},
    })
}

impl FirstSliceTypeScriptProgramProvider for Provider {
    fn identity(&self) -> ContentHash {
        content_hash(b"deterministic-umd-type-use-fixture")
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        &self.template
    }

    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        let source = |path: &str| {
            request
                .sources
                .iter()
                .find(|input| input.path == path)
                .unwrap()
        };
        let virtual_path = |path: &str| format!("/__rootlight_project__/{path}");
        let main = &source(CONSUMER_PATH).text;
        assert_eq!(main, CONSUMER);
        let provider = &source(PROVIDER_PATH).text;
        let observed = provider.contains(GLOBAL_ALIAS).then(|| {
            let start = main.find("External.Label").unwrap();
            let member = start + "External.".len();
            let end = member + "Label".len();
            let mut target = declaration(provider, DEFINITION, "Label");
            target["path"] = json!(virtual_path(PROVIDER_PATH));
            json!({
                "source": virtual_path(CONSUMER_PATH),
                "qualified": {"start": start, "end": end},
                "qualifier": {"start": start, "end": start + "External".len()},
                "member": {"start": member, "end": end},
                "name": "Label", "target": target,
                "namespace": declaration(provider, NAMESPACE, "Local"),
                "export_assignment": declaration(provider, ASSIGNMENT, "Local"),
                "global_alias": declaration(provider, GLOBAL_ALIAS, "External"),
            })
        });
        let members = [CONSUMER_PATH, PROVIDER_PATH].map(|path| {
            let input = source(path);
            json!({"path": virtual_path(path), "origin": "project",
                "file_id": input.file_id, "content_hash": input.content_hash})
        });
        let roots = [virtual_path(CONSUMER_PATH), virtual_path(PROVIDER_PATH)];
        let diagnostics = if observed.is_some() {
            json!([{"code": 2686, "category": "error", "message": "The runtime value refers to a UMD global from a module."}])
        } else {
            json!([{"code": 2503, "category": "error", "message": "Cannot find namespace 'External'."}])
        };
        let mut lookups = Vec::new();
        let mut programs = Vec::new();
        for profile in &request.profiles {
            let lookup_start = lookups.len();
            lookups.extend(
                [profile.config_path.as_str(), CONSUMER_PATH, PROVIDER_PATH].map(|path| {
                    json!({"operation": "read_file", "path": virtual_path(path),
                    "outcome": "present", "content_hash": source(path).content_hash})
                }),
            );
            let mut program = json!({
                "id": profile.id, "config_path": profile.config_path,
                "effective_options": profile.options_overrides, "root_files": roots,
                "source_files": members, "imports": [], "diagnostics": diagnostics,
                "lookup_start": lookup_start, "configuration_lookup_end": lookup_start + 1,
                "lookup_end": lookups.len(), "configuration_diagnostics": [],
            });
            if (profile.id == "first" || self.second_observes)
                && let Some(row) = &observed
            {
                program["umd_type_bindings"] = json!([row]);
            }
            programs.push(program);
        }
        let response = serde_json::to_vec(&json!({
            "schema": "rootlight.typescript_program_result/1",
            "request_id": request.request_id, "compiler_version": request.compiler.version,
            "bundle_digest": request.compiler.bundle_digest, "scope": "compiler_program_only",
            "programs": programs, "lookups": lookups,
        }))
        .unwrap();
        decode_typescript_program_result(request, &response, cancellation).unwrap();
        Ok(response)
    }
}

fn fixture() -> TempDir {
    let root = temporary();
    for (name, source) in [
        (
            "tsconfig.json",
            "{\"files\":[\"consumer.ts\",\"provider.d.ts\"],\"compilerOptions\":{\"noEmit\":true,\"noLib\":true}}",
        ),
        (CONSUMER_PATH, CONSUMER),
        (PROVIDER_PATH, PROVIDER_SOURCE),
    ] {
        fs::write(root.path().join(name), source).unwrap();
    }
    root
}

fn service(second_observes: Option<bool>) -> FirstSliceService {
    let mut service = FirstSliceService::new_with_storage(
        8,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(Project)),
    )
    .unwrap();
    if let Some(second_observes) = second_observes {
        service
            .configure_typescript_program_provider(
                Some(Arc::new(Provider::new(second_observes))),
                &Cancellation::new(),
            )
            .unwrap();
    }
    service
}

fn index(service: &mut FirstSliceService, root: &TempDir) -> GenerationId {
    let receipt = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &Cancellation::new())
        .unwrap();
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback")),
        "{:?}",
        receipt.diagnostics
    );
    receipt.generation
}

fn exactly_one<T>(mut rows: impl Iterator<Item = T>) -> T {
    let row = rows.next().expect("expected the exact written fact");
    assert!(rows.next().is_none());
    row
}

fn occurrence_at<'a>(
    document: &'a NormalizedIrDocument,
    path: &str,
    name_start: usize,
    name: &str,
    role: OccurrenceRole,
) -> &'a OccurrenceRecord {
    let file = exactly_one(document.files.iter().filter(|file| file.path == path));
    let span = SourceSpan::new(
        file.id,
        u64::try_from(name_start).unwrap(),
        u64::try_from(name_start + name.len()).unwrap(),
    )
    .unwrap();
    exactly_one(
        document
            .occurrences
            .iter()
            .filter(|row| row.role == role && row.source.span() == span),
    )
}

fn entity(document: &NormalizedIrDocument, id: SymbolId) -> &EntityRecord {
    exactly_one(document.entities.iter().filter(|entity| entity.id == id))
}

fn written(document: &NormalizedIrDocument, source: &SourceRef) -> serde_json::Value {
    let span = source.span();
    let file = exactly_one(document.files.iter().filter(|file| file.id == span.file()));
    assert_eq!(source.content_hash(), file.content_hash);
    json!([
        file.path,
        span.start_byte(),
        span.end_byte(),
        source.content_hash()
    ])
}

fn geometry(document: &NormalizedIrDocument, occurrence: &OccurrenceRecord) -> serde_json::Value {
    let owner = occurrence.enclosing.map(|id| entity(document, id));
    json!({
        "role": occurrence.role, "syntax": occurrence.syntax_kind,
        "source": written(document, &occurrence.source),
        "evidence": occurrence.evidence.source.as_ref().map(|source| written(document, source)),
        "name": occurrence.syntactic_text_hash, "confidence": occurrence.confidence.get(),
        "owner": owner.map(|owner| {
            json!([owner.kind, owner.canonical_name, written(document, owner.evidence.source.as_ref().unwrap())])
        }),
    })
}

fn inspect(document: &NormalizedIrDocument, provider: &str, resolved: bool) -> serde_json::Value {
    let start = CONSUMER.find("External.Label").unwrap();
    let qualifier = occurrence_at(
        document,
        CONSUMER_PATH,
        start,
        "External",
        OccurrenceRole::Reference,
    );
    let member = occurrence_at(
        document,
        CONSUMER_PATH,
        start + "External.".len(),
        "Label",
        OccurrenceRole::TypeUse,
    );
    let runtime_start = CONSUMER.find("new External").unwrap() + "new ".len();
    let runtime = occurrence_at(
        document,
        CONSUMER_PATH,
        runtime_start,
        "External",
        OccurrenceRole::CallSite,
    );
    let runtime_reference = occurrence_at(
        document,
        CONSUMER_PATH,
        runtime_start,
        "External",
        OccurrenceRole::Reference,
    );
    let definition = occurrence_at(
        document,
        PROVIDER_PATH,
        provider.find(DEFINITION).unwrap() + "export type ".len(),
        "Label",
        OccurrenceRole::Definition,
    );
    assert_eq!(qualifier.syntax_kind, TYPE_QUALIFIER);
    assert_eq!(member.syntax_kind, TYPE_MEMBER);
    assert_eq!(runtime.syntax_kind, "typescript.unproved_constructor.call");
    for native in [qualifier, runtime] {
        assert_eq!(
            native.target,
            OccurrenceTarget::Unresolved {
                text_hash: native.syntactic_text_hash
            }
        );
    }
    assert_eq!(
        member.source.content_hash(),
        content_hash(CONSUMER.as_bytes())
    );
    assert_eq!(
        definition.source.content_hash(),
        content_hash(provider.as_bytes())
    );
    let owner = entity(document, member.enclosing.unwrap());
    assert_eq!(owner.kind, EntityKind::Variable);
    assert_eq!(owner.canonical_name, "observed");
    let OccurrenceTarget::Resolved { symbol } = definition.target else {
        panic!("the independently analyzed provider retains its type definition");
    };
    let target = entity(document, symbol);
    assert_eq!(target.kind, EntityKind::TypeAlias);
    assert_eq!(target.canonical_name, "Label");
    assert_eq!(target.tier, AnalysisTier::TierB);
    let Some(ContainerRef::Entity(namespace)) = target.container else {
        panic!("the type declaration remains owned by the provider namespace");
    };
    let namespace = entity(document, namespace);
    assert_eq!(namespace.kind, EntityKind::Namespace);
    assert_eq!(namespace.canonical_name, "Local");
    let namespace_source = namespace.evidence.source.as_ref().unwrap();
    let definition_source = target.evidence.source.as_ref().unwrap();
    for source in [namespace_source, definition_source] {
        assert_eq!(source.span().file(), definition.file);
    }
    assert!(namespace_source.span().start_byte() < definition_source.span().start_byte());
    assert!(definition_source.span().end_byte() < namespace_source.span().end_byte());

    let relations = document.relations.iter().filter(|row| {
        row.subject == RelationEndpoint::Occurrence(member.id)
            || (row.predicate == RelationPredicate::UsesType
                && row.evidence.source.as_ref() == Some(&member.source))
    });
    let binding = if resolved {
        assert_eq!(member.target, OccurrenceTarget::Resolved { symbol });
        let relation = exactly_one(relations);
        assert_eq!(relation.subject, RelationEndpoint::Occurrence(member.id));
        assert_eq!(relation.predicate, RelationPredicate::UsesType);
        assert_eq!(relation.object, RelationEndpoint::Entity(symbol));
        assert_eq!(relation.evidence.source.as_ref(), Some(&member.source));
        assert_eq!(relation.provenance, member.provenance);
        assert_eq!(relation.confidence, member.confidence);
        Some(relation.predicate)
    } else {
        assert_eq!(
            member.target,
            OccurrenceTarget::Unresolved {
                text_hash: member.syntactic_text_hash
            }
        );
        assert_eq!(relations.count(), 0);
        None
    };
    assert_ne!(
        runtime_reference.target,
        OccurrenceTarget::Resolved { symbol }
    );
    assert!(!document.relations.iter().any(|row| {
        row.subject == RelationEndpoint::Occurrence(qualifier.id)
            || (row.subject == RelationEndpoint::Occurrence(runtime_reference.id)
                && row.object == RelationEndpoint::Entity(symbol))
            || (matches!(
                row.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            ) && (row.subject == RelationEndpoint::Occurrence(runtime.id)
                || row.evidence.source.as_ref() == Some(&runtime.source)))
    }));
    let qualifier_producer = exactly_one(
        document
            .provenance
            .iter()
            .filter(|record| record.id == qualifier.provenance),
    );
    assert_eq!(qualifier_producer.producer.name(), PROJECT_PRODUCER);
    assert_eq!(qualifier_producer.tier, AnalysisTier::TierB);

    json!({
        "member": geometry(document, member),
        "qualifier": geometry(document, qualifier),
        "runtime": geometry(document, runtime),
        "runtime_reference": geometry(document, runtime_reference),
        "definition": written(document, &definition.source),
        "namespace": written(document, namespace_source),
        "binding": binding,
    })
}

fn inspect_generation(
    service: &FirstSliceService,
    generation: GenerationId,
    provider: &str,
    resolved: bool,
) -> serde_json::Value {
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    inspect(snapshot.document(), provider, resolved)
}

#[test]
fn umd_deep_type_use_preserves_the_native_site_and_retracts_after_provider_edit() {
    let root = fixture();
    let mut native = service(None);
    let native_generation = index(&mut native, &root);
    let before = inspect_generation(&native, native_generation, PROVIDER_SOURCE, false);

    let mut configured = service(Some(true));
    let first = index(&mut configured, &root);
    let selected = inspect_generation(&configured, first, PROVIDER_SOURCE, true);
    let document = configured
        .loaded_generation_snapshot(first)
        .unwrap()
        .document()
        .clone();
    let cancellation = Cancellation::new();
    let context = rootlight_resolve::ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED));
    let engine = |work| {
        rootlight_resolve::ResolutionEngine::new(
            rootlight_resolve::ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, work)
                .unwrap(),
        )
    };
    let (native_frame, refused) = engine(1)
        .apply_document_bounded(document, context, &cancellation)
        .unwrap();
    assert!(!refused.fits());
    assert_eq!(inspect(&native_frame, PROVIDER_SOURCE, false), before);
    let estimate = rootlight_resolve::ResolutionEngine::default()
        .estimate_work(&native_frame, &cancellation)
        .unwrap();
    let (exact, actual) = engine(estimate.required)
        .apply_document_bounded(native_frame.clone(), context, &cancellation)
        .unwrap();
    assert_eq!(actual.required, estimate.required);
    assert!(actual.fits());
    assert_eq!(inspect(&exact, PROVIDER_SOURCE, true), selected);
    let (_, short) = engine(estimate.required - 1)
        .apply_document_bounded(native_frame, context, &cancellation)
        .unwrap();
    assert!(!short.fits());

    for field in [
        "member",
        "qualifier",
        "runtime",
        "runtime_reference",
        "definition",
        "namespace",
    ] {
        assert_eq!(selected[field], before[field], "{field}");
    }
    assert_eq!(index(&mut configured, &root), first);

    let path = root.path().join(PROVIDER_PATH);
    let edited_source = PROVIDER_SOURCE.replace(GLOBAL_ALIAS, EDITED_ALIAS);
    assert_eq!(edited_source.len(), PROVIDER_SOURCE.len());
    fs::write(&path, &edited_source).unwrap();
    let edited = index(&mut configured, &root);
    assert_ne!(edited, first);
    let withdrawn = inspect_generation(&configured, edited, &edited_source, false);
    assert_eq!(selected["member"], withdrawn["member"]);
    let mut fresh_edit = service(Some(true));
    let fresh_edited = index(&mut fresh_edit, &root);
    assert_eq!(
        withdrawn,
        inspect_generation(&fresh_edit, fresh_edited, &edited_source, false)
    );

    fs::write(path, PROVIDER_SOURCE).unwrap();
    let restored = index(&mut configured, &root);
    assert_eq!(
        selected,
        inspect_generation(&configured, restored, PROVIDER_SOURCE, true)
    );
    assert_eq!(index(&mut configured, &root), restored);
    let mut fresh_restore = service(Some(true));
    let fresh_restored = index(&mut fresh_restore, &root);
    assert_eq!(
        selected,
        inspect_generation(&fresh_restore, fresh_restored, PROVIDER_SOURCE, true)
    );
}

#[test]
fn umd_deep_type_use_stays_unresolved_when_an_applicable_profile_lacks_the_observation() {
    let root = fixture();
    let mut configured = service(Some(false));
    let generation = index(&mut configured, &root);
    let missing = inspect_generation(&configured, generation, PROVIDER_SOURCE, false);
    let mut native = service(None);
    let native_generation = index(&mut native, &root);
    assert_eq!(
        missing,
        inspect_generation(&native, native_generation, PROVIDER_SOURCE, false)
    );
}
