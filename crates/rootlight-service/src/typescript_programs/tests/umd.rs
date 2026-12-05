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

pub(super) struct Project;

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
    export_equals: bool,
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
            export_equals: false,
        }
    }

    fn combined() -> Self {
        Self {
            export_equals: true,
            ..Self::new(true)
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
        if self.export_equals {
            content_hash(b"deterministic-umd-and-export-equals-fixture")
        } else {
            content_hash(b"deterministic-umd-type-use-fixture")
        }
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
            if self.export_equals {
                let assignment = declaration(provider, ASSIGNMENT, "Local");
                program["export_equals_bindings"] = json!([{
                    "source": virtual_path(PROVIDER_PATH),
                    "statement": assignment["declaration"], "operand": assignment["name"],
                    "name": "Local",
                    "target": declaration(provider, "declare class Local {}", "Local"),
                    "namespace": declaration(provider, NAMESPACE, "Local"),
                }]);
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
        "TypeScript project analysis must complete without fallback"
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

fn expected_document_work(document: &NormalizedIrDocument, cancellation: &Cancellation) -> usize {
    let reporter = rootlight_resolve::ResolutionEngine::default();
    let report = reporter.estimate_work(document, cancellation).unwrap();
    let runtime_start = CONSUMER.find("new External").unwrap() + "new ".len();
    let reference = occurrence_at(
        document,
        CONSUMER_PATH,
        runtime_start,
        "External",
        OccurrenceRole::Reference,
    );
    assert_eq!(reference.syntax_kind, "typescript.identifier.reference");
    assert_eq!(
        reference.target,
        OccurrenceTarget::Unresolved {
            text_hash: reference.syntactic_text_hash,
        }
    );
    let decisions = reporter.resolve(document, cancellation).unwrap();
    let reported = exactly_one(
        decisions
            .decisions
            .iter()
            .filter(|decision| decision.occurrence == reference.id),
    );
    assert!(matches!(
        reported.outcome,
        rootlight_resolve::ResolutionOutcome::Unresolved {
            reason: rootlight_resolve::UnresolvedReason::NoCandidate,
            ..
        }
    ));
    assert!(reported.explanation.rejected_candidates.is_empty());

    // Document application skips the single empty bare-reference lookup that
    // the standalone report must still account for.
    report.required.checked_sub(1).unwrap()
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
    let required = expected_document_work(&native_frame, &cancellation);
    let (exact, actual) = engine(required)
        .apply_document_bounded(native_frame.clone(), context, &cancellation)
        .unwrap();
    assert_eq!(actual.required, required);
    assert!(actual.fits());
    assert_eq!(inspect(&exact, PROVIDER_SOURCE, true), selected);
    let (_, short) = engine(required.checked_sub(1).unwrap())
        .apply_document_bounded(native_frame, context, &cancellation)
        .unwrap();
    assert_eq!(short.required, required);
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

#[test]
fn umd_and_export_equals_share_the_exact_bounded_selection_budget() {
    let root = fixture();
    let mut configured = service(None);
    configured
        .configure_typescript_program_provider(
            Some(Arc::new(Provider::combined())),
            &Cancellation::new(),
        )
        .unwrap();
    let generation = index(&mut configured, &root);
    let document = configured
        .loaded_generation_snapshot(generation)
        .unwrap()
        .document()
        .clone();
    let selected_type = inspect(&document, PROVIDER_SOURCE, true);
    let operand_start = PROVIDER_SOURCE.find(ASSIGNMENT).unwrap() + "export = ".len();
    let check_export = |document: &NormalizedIrDocument, chosen: bool| {
        let site = occurrence_at(
            document,
            PROVIDER_PATH,
            operand_start,
            "Local",
            OccurrenceRole::Reference,
        );
        assert_eq!(
            site.syntax_kind,
            "typescript.export_assignment_operand.reference"
        );
        let mut targets = std::collections::BTreeSet::new();
        for (statement, kind) in [
            ("declare class Local {}", EntityKind::Class),
            (NAMESPACE, EntityKind::Namespace),
        ] {
            let name_start = declaration(PROVIDER_SOURCE, statement, "Local")["name"]["start"]
                .as_u64()
                .unwrap();
            let definition = occurrence_at(
                document,
                PROVIDER_PATH,
                usize::try_from(name_start).unwrap(),
                "Local",
                OccurrenceRole::Definition,
            );
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("the source-owned declaration remains resolved");
            };
            assert_eq!(entity(document, symbol).kind, kind);
            if kind == EntityKind::Class {
                if chosen {
                    assert_eq!(site.target, definition.target);
                } else {
                    assert_ne!(site.target, definition.target);
                }
            }
            if !chosen || kind == EntityKind::Class {
                targets.insert(symbol);
            }
        }
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && (edge.subject == RelationEndpoint::Occurrence(site.id)
                        || edge.evidence.source.as_ref() == Some(&site.source))
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), targets.len());
        for edge in edges {
            assert_eq!(edge.subject, RelationEndpoint::Occurrence(site.id));
            assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
            if chosen {
                assert_eq!(edge.provenance, site.provenance);
            } else {
                let producer = exactly_one(
                    document
                        .provenance
                        .iter()
                        .filter(|row| row.id == edge.provenance),
                );
                assert_eq!(producer.producer.name(), PROJECT_PRODUCER);
            }
            let RelationEndpoint::Entity(target) = edge.object else {
                panic!("the export refers to a source-owned entity");
            };
            assert!(targets.remove(&target));
        }
        assert!(targets.is_empty());
        let producer = exactly_one(
            document
                .provenance
                .iter()
                .filter(|row| row.id == site.provenance),
        );
        if chosen {
            assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Rule);
            assert_eq!(
                producer.rule.as_deref(),
                Some("typescript-compiler-export-equals-v1.host-selected-programs")
            );
        } else {
            assert_eq!(producer.producer.name(), PROJECT_PRODUCER);
        }
    };
    check_export(&document, true);
    let cancellation = Cancellation::new();
    let context = rootlight_resolve::ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED));
    let engine = |work| {
        rootlight_resolve::ResolutionEngine::new(
            rootlight_resolve::ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, work)
                .unwrap(),
        )
    };
    let (native, refused) = engine(1)
        .apply_document_bounded(document, context, &cancellation)
        .unwrap();
    assert!(!refused.fits());
    inspect(&native, PROVIDER_SOURCE, false);
    check_export(&native, false);
    let required = expected_document_work(&native, &cancellation);
    let (exact, actual) = engine(required)
        .apply_document_bounded(native.clone(), context, &cancellation)
        .unwrap();
    assert_eq!(actual.required, required);
    assert!(actual.fits());
    assert_eq!(inspect(&exact, PROVIDER_SOURCE, true), selected_type);
    check_export(&exact, true);
    let (_, short) = engine(required.checked_sub(1).unwrap())
        .apply_document_bounded(native, context, &cancellation)
        .unwrap();
    assert_eq!(short.required, required);
    assert!(!short.fits());
}

mod export_equals {
    use super::*;
    use std::collections::BTreeSet;

    const SOURCE: &str = "// λ🧭\ndeclare namespace MergedKit { export type Label = string; }\n\
        declare class MergedKit {}\nexport = MergedKit;\n";
    const CLASS: &str = "declare class MergedKit {}";
    const SPACE: &str = "declare namespace MergedKit { export type Label = string; }";
    const EXPORT: &str = "export = MergedKit;";
    const EDIT: &str = "export = MergedKjt;";
    const PLAIN_PATH: &str = "default.ts";
    const PLAIN: &str = "const fallback = 7;\nexport default fallback;\n";
    const PLUGIN_PATH: &str = "plugin.d.ts";
    const PLUGIN: &str = "declare class Plugin {}\nexport = Plugin;\n";

    struct ExportProvider {
        template: TypeScriptProgramRequest,
        second_observes: bool,
    }

    impl ExportProvider {
        fn new(second_observes: bool) -> Self {
            let mut template = Provider::new(true).template;
            template.request_id = "export-equals-service-fixture".to_owned();
            Self {
                template,
                second_observes,
            }
        }
    }

    impl FirstSliceTypeScriptProgramProvider for ExportProvider {
        fn identity(&self) -> ContentHash {
            content_hash(b"deterministic-export-equals-service-fixture")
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
            let provider = &source(PROVIDER_PATH).text;
            assert_eq!(source(PLAIN_PATH).text, PLAIN);
            assert_eq!(source(PLUGIN_PATH).text, PLUGIN);
            let observed = provider.contains(EXPORT).then(|| {
                let statement = declaration(provider, EXPORT, "MergedKit");
                json!({
                    "source": virtual_path(PROVIDER_PATH),
                    "statement": statement["declaration"], "operand": statement["name"],
                    "name": "MergedKit", "target": declaration(provider, CLASS, "MergedKit"),
                    "namespace": declaration(provider, SPACE, "MergedKit"),
                })
            });
            let members = [PROVIDER_PATH, PLAIN_PATH, PLUGIN_PATH].map(|path| {
                let input = source(path);
                json!({"path": virtual_path(path), "origin": "project", "file_id": input.file_id,
                    "content_hash": input.content_hash})
            });
            let roots = [PROVIDER_PATH, PLAIN_PATH, PLUGIN_PATH].map(virtual_path);
            let mut lookups = Vec::new();
            let mut programs = Vec::new();
            for profile in &request.profiles {
                let start = lookups.len();
                lookups.extend([profile.config_path.as_str(), PROVIDER_PATH, PLAIN_PATH, PLUGIN_PATH].map(|path| {
                    json!({"operation": "read_file", "path": virtual_path(path), "outcome": "present",
                        "content_hash": source(path).content_hash})
                }));
                let mut program = json!({
                    "id": profile.id, "config_path": profile.config_path,
                    "effective_options": profile.options_overrides, "root_files": roots,
                    "source_files": members, "imports": [], "diagnostics": [],
                    "lookup_start": start, "configuration_lookup_end": start + 1,
                    "lookup_end": lookups.len(), "configuration_diagnostics": [],
                });
                if (profile.id == "first" || self.second_observes)
                    && let Some(row) = &observed
                {
                    program["export_equals_bindings"] = json!([row]);
                }
                programs.push(program);
            }
            let response = serde_json::to_vec(&json!({
                "schema": "rootlight.typescript_program_result/1", "request_id": request.request_id,
                "compiler_version": request.compiler.version, "bundle_digest": request.compiler.bundle_digest,
                "scope": "compiler_program_only", "programs": programs, "lookups": lookups,
            })).unwrap();
            decode_typescript_program_result(request, &response, cancellation).unwrap();
            Ok(response)
        }
    }

    fn export_fixture() -> TempDir {
        let root = temporary();
        for (path, text) in [
            (
                "tsconfig.json",
                "{\"files\":[\"provider.d.ts\",\"default.ts\",\"plugin.d.ts\"],\"compilerOptions\":{\"noEmit\":true,\"noLib\":true}}",
            ),
            (PROVIDER_PATH, SOURCE),
            (PLAIN_PATH, PLAIN),
            (PLUGIN_PATH, PLUGIN),
        ] {
            fs::write(root.path().join(path), text).unwrap();
        }
        root
    }

    fn export_service(second_observes: Option<bool>) -> FirstSliceService {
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
                    Some(Arc::new(ExportProvider::new(second_observes))),
                    &Cancellation::new(),
                )
                .unwrap();
        }
        service
    }

    fn definition<'a>(
        document: &'a NormalizedIrDocument,
        text: &str,
        marker: &str,
        prefix: &str,
    ) -> &'a OccurrenceRecord {
        occurrence_at(
            document,
            PROVIDER_PATH,
            text.find(marker).unwrap() + prefix.len(),
            "MergedKit",
            OccurrenceRole::Definition,
        )
    }

    fn objects(site: &OccurrenceRecord) -> BTreeSet<SymbolId> {
        match &site.target {
            OccurrenceTarget::Resolved { symbol } => BTreeSet::from([*symbol]),
            OccurrenceTarget::Candidates { symbols, .. } => symbols.iter().copied().collect(),
            OccurrenceTarget::Unresolved { .. } => BTreeSet::new(),
        }
    }

    fn inspect_export(
        document: &NormalizedIrDocument,
        text: &str,
        chosen: bool,
    ) -> serde_json::Value {
        let class = definition(document, text, CLASS, "declare class ");
        let namespace = definition(document, text, SPACE, "declare namespace ");
        let (
            OccurrenceTarget::Resolved { symbol: class_id },
            OccurrenceTarget::Resolved {
                symbol: namespace_id,
            },
        ) = (&class.target, &namespace.target)
        else {
            panic!("both real merged declarations retain their own Definitions");
        };
        let class_entity = entity(document, *class_id);
        let namespace_entity = entity(document, *namespace_id);
        assert_eq!(
            (class_entity.kind, namespace_entity.kind),
            (EntityKind::Class, EntityKind::Namespace)
        );
        assert_eq!(class_entity.canonical_name, "MergedKit");
        assert_eq!(namespace_entity.canonical_name, "MergedKit");
        assert_ne!(class_id, namespace_id);
        assert_eq!(class_entity.container, namespace_entity.container);
        let Some(ContainerRef::Entity(module)) = class_entity.container else {
            panic!("both declarations belong to their source module");
        };
        assert_eq!(entity(document, module).kind, EntityKind::Module);
        for (site, target) in [(class, class_entity), (namespace, namespace_entity)] {
            assert_eq!(target.tier, AnalysisTier::TierB);
            assert_eq!(site.source.content_hash(), content_hash(text.as_bytes()));
            assert_eq!(site.evidence.source.as_ref(), Some(&site.source));
        }
        let original = text.contains(EXPORT);
        let operand = if original { "MergedKit" } else { "MergedKjt" };
        let site = occurrence_at(
            document,
            PROVIDER_PATH,
            text.find("export = ").unwrap() + "export = ".len(),
            operand,
            OccurrenceRole::Reference,
        );
        let edges = document
            .relations
            .iter()
            .filter(|row| {
                row.predicate == RelationPredicate::RefersTo
                    && (row.subject == RelationEndpoint::Occurrence(site.id)
                        || row.evidence.source.as_ref() == Some(&site.source))
            })
            .collect::<Vec<_>>();
        if chosen {
            assert!(original);
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: *class_id }
            );
            let [edge] = edges.as_slice() else {
                panic!("the selected export operand has exactly one edge: {edges:?}");
            };
            assert_eq!(edge.subject, RelationEndpoint::Occurrence(site.id));
            assert_eq!(edge.object, RelationEndpoint::Entity(*class_id));
            assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
            assert_eq!(edge.provenance, site.provenance);
            let producer = exactly_one(
                document
                    .provenance
                    .iter()
                    .filter(|row| row.id == site.provenance),
            );
            assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Rule);
            assert!(producer.rule.is_some());
        } else if original {
            assert_eq!(objects(site), BTreeSet::from([*class_id, *namespace_id]));
            assert_eq!(
                edges.len(),
                2,
                "the unselected source keeps its two Project-owned edges"
            );
            let mut targets = BTreeSet::new();
            for edge in &edges {
                assert_eq!(edge.subject, RelationEndpoint::Occurrence(site.id));
                assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
                let RelationEndpoint::Entity(target) = edge.object else {
                    panic!("Project refers to the actual declaration");
                };
                targets.insert(target);
                let producer = exactly_one(
                    document
                        .provenance
                        .iter()
                        .filter(|row| row.id == edge.provenance),
                );
                assert_eq!(producer.producer.name(), PROJECT_PRODUCER);
                assert_eq!(
                    producer.rule.as_deref(),
                    Some("rootlight.project-structural.v1")
                );
            }
            assert_eq!(targets, BTreeSet::from([*class_id, *namespace_id]));
        } else {
            assert_eq!(
                site.target,
                OccurrenceTarget::Unresolved {
                    text_hash: site.syntactic_text_hash
                }
            );
            assert!(
                edges.is_empty(),
                "the renamed operand has no source-backed declaration"
            );
        }
        let plugin_definition = occurrence_at(
            document,
            PLUGIN_PATH,
            PLUGIN.find("Plugin").unwrap(),
            "Plugin",
            OccurrenceRole::Definition,
        );
        let plugin_use = occurrence_at(
            document,
            PLUGIN_PATH,
            PLUGIN.rfind("Plugin").unwrap(),
            "Plugin",
            OccurrenceRole::Reference,
        );
        assert_eq!(plugin_use.target, plugin_definition.target);
        let fallback_definition = occurrence_at(
            document,
            PLAIN_PATH,
            PLAIN.find("fallback").unwrap(),
            "fallback",
            OccurrenceRole::Definition,
        );
        let fallback_use = occurrence_at(
            document,
            PLAIN_PATH,
            PLAIN.rfind("fallback").unwrap(),
            "fallback",
            OccurrenceRole::Reference,
        );
        assert_eq!(fallback_use.target, fallback_definition.target);
        json!({
            "operand": geometry(document, site),
            "class_definition": geometry(document, class), "namespace_definition": geometry(document, namespace),
            "class": written(document, class_entity.evidence.source.as_ref().unwrap()),
            "namespace": written(document, namespace_entity.evidence.source.as_ref().unwrap()),
            "plugin": geometry(document, plugin_use), "default": geometry(document, fallback_use),
            "chosen": chosen, "refers_to": edges.len(),
        })
    }

    fn export_generation(
        service: &FirstSliceService,
        generation: GenerationId,
        text: &str,
        chosen: bool,
    ) -> serde_json::Value {
        inspect_export(
            service
                .loaded_generation_snapshot(generation)
                .unwrap()
                .document(),
            text,
            chosen,
        )
    }

    #[test]
    fn export_equals_selects_the_class_and_retracts_after_an_actual_operand_edit() {
        let root = export_fixture();
        let mut plain = export_service(None);
        let old = index(&mut plain, &root);
        let baseline = export_generation(&plain, old, SOURCE, false);
        let mut configured = export_service(Some(true));
        let first = index(&mut configured, &root);
        let selected = export_generation(&configured, first, SOURCE, true);
        for field in [
            "operand",
            "class_definition",
            "namespace_definition",
            "class",
            "namespace",
            "plugin",
            "default",
        ] {
            assert_eq!(selected[field], baseline[field], "{field}");
        }
        assert_eq!(index(&mut configured, &root), first);
        let document = configured
            .loaded_generation_snapshot(first)
            .unwrap()
            .document()
            .clone();
        let selected_provenance = occurrence_at(
            &document,
            PROVIDER_PATH,
            SOURCE.find(EXPORT).unwrap() + "export = ".len(),
            "MergedKit",
            OccurrenceRole::Reference,
        )
        .provenance;
        let cancellation = Cancellation::new();
        let context =
            rootlight_resolve::ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED));
        let engine = |work| {
            rootlight_resolve::ResolutionEngine::new(
                rootlight_resolve::ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, work)
                    .unwrap(),
            )
        };
        let (native, work) = engine(1)
            .apply_document_bounded(document.clone(), context, &cancellation)
            .unwrap();
        assert!(!work.fits());
        assert_eq!(inspect_export(&native, SOURCE, false), baseline);
        let recovered = occurrence_at(
            &native,
            PROVIDER_PATH,
            SOURCE.find(EXPORT).unwrap() + "export = ".len(),
            "MergedKit",
            OccurrenceRole::Reference,
        );
        assert_ne!(recovered.provenance, selected_provenance);
        assert!(
            !native
                .relations
                .iter()
                .any(|row| row.provenance == selected_provenance)
        );
        let (reapplied, work) = rootlight_resolve::ResolutionEngine::default()
            .apply_document_bounded(native, context, &cancellation)
            .unwrap();
        assert!(work.fits());
        assert_eq!(inspect_export(&reapplied, SOURCE, true), selected);
        let mut removed = document;
        removed
            .extensions
            .retain(|row| row.namespace != rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE);
        let (withdrawn, work) = engine(1)
            .apply_document_bounded(removed, context, &cancellation)
            .unwrap();
        assert!(
            work.fits(),
            "an absent capture requires no compiler selection"
        );
        assert_eq!(inspect_export(&withdrawn, SOURCE, false), baseline);
        let recovered = occurrence_at(
            &withdrawn,
            PROVIDER_PATH,
            SOURCE.find(EXPORT).unwrap() + "export = ".len(),
            "MergedKit",
            OccurrenceRole::Reference,
        );
        assert_ne!(recovered.provenance, selected_provenance);
        assert!(
            !withdrawn
                .relations
                .iter()
                .any(|row| row.provenance == selected_provenance)
        );

        let edited_source = SOURCE.replace(EXPORT, EDIT);
        assert_eq!(edited_source.len(), SOURCE.len());
        assert_eq!(
            SOURCE
                .bytes()
                .zip(edited_source.bytes())
                .filter(|(before, after)| before != after)
                .count(),
            1
        );
        let path = root.path().join(PROVIDER_PATH);
        fs::write(&path, &edited_source).unwrap();
        let edited = index(&mut configured, &root);
        assert_ne!(edited, first);
        let changed = export_generation(&configured, edited, &edited_source, false);
        let mut fresh_edit = export_service(Some(true));
        let fresh_edited = index(&mut fresh_edit, &root);
        assert_eq!(
            changed,
            export_generation(&fresh_edit, fresh_edited, &edited_source, false)
        );
        fs::write(&path, SOURCE).unwrap();
        let restored = index(&mut configured, &root);
        assert_eq!(
            selected,
            export_generation(&configured, restored, SOURCE, true)
        );
        assert_eq!(index(&mut configured, &root), restored);
        let mut fresh_restore = export_service(Some(true));
        let fresh_restored = index(&mut fresh_restore, &root);
        assert_eq!(
            selected,
            export_generation(&fresh_restore, fresh_restored, SOURCE, true)
        );
    }

    #[test]
    fn export_equals_keeps_the_project_pair_when_an_applicable_profile_lacks_the_row() {
        let root = export_fixture();
        let mut native = export_service(None);
        let native_generation = index(&mut native, &root);
        let baseline = export_generation(&native, native_generation, SOURCE, false);
        let mut missing = export_service(Some(false));
        let generation = index(&mut missing, &root);
        assert_eq!(
            export_generation(&missing, generation, SOURCE, false),
            baseline
        );
    }
}

mod constructor_alias {
    //! An authenticated global-export reference does not prove constructor dispatch.
    //! The real Project donor retains the separate native CallSite and its gap.

    use super::*;

    const CONSTRUCTION: &str = "new PublicKit(1)";
    const CONSTRUCTOR_SOURCE: &str = "// λ🧭\nconst instance = new PublicKit(1);\n";
    const LOCAL_SPACE: &str = "declare namespace InternalKit { export type Label = string; }";
    const LOCAL_CLASS: &str = "declare class InternalKit { constructor(value: number); }";
    const LOCAL_EXPORT: &str = "export = InternalKit;";
    const ALIAS: &str = "export as namespace PublicKit;";
    const RENAMED_ALIAS: &str = "export as namespace PublicKjt;";
    const DECLARATIONS: &str = "declare namespace InternalKit { export type Label = string; }\n\
        declare class InternalKit { constructor(value: number); }\n\
        export = InternalKit;\nexport as namespace PublicKit;\n";

    struct ConstructorProvider {
        template: TypeScriptProgramRequest,
        second_observes: bool,
    }

    impl ConstructorProvider {
        fn new(second_observes: bool) -> Self {
            let mut template = Provider::new(true).template;
            template.request_id = "umd-constructor-alias-service-fixture".to_owned();
            Self {
                template,
                second_observes,
            }
        }
    }

    impl FirstSliceTypeScriptProgramProvider for ConstructorProvider {
        fn identity(&self) -> ContentHash {
            content_hash(b"deterministic-umd-constructor-alias-service-fixture")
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
            let absolute = |path: &str| format!("/__rootlight_project__/{path}");
            let main = &source(CONSUMER_PATH).text;
            let provider = &source(PROVIDER_PATH).text;
            assert_eq!(main, CONSTRUCTOR_SOURCE);
            let assignment = declaration(provider, LOCAL_EXPORT, "InternalKit");
            let class_guard = json!({
                "source": absolute(PROVIDER_PATH), "statement": assignment["declaration"],
                "operand": assignment["name"], "name": "InternalKit",
                "target": declaration(provider, LOCAL_CLASS, "InternalKit"),
                "namespace": declaration(provider, LOCAL_SPACE, "InternalKit"),
            });
            let alias = provider.contains(ALIAS).then(|| {
                let construction = declaration(main, CONSTRUCTION, "PublicKit");
                let mut target = declaration(provider, ALIAS, "PublicKit");
                target["path"] = json!(absolute(PROVIDER_PATH));
                json!({"source": absolute(CONSUMER_PATH), "construction": construction["declaration"],
                    "callee": construction["name"], "name": "PublicKit", "target": target})
            });
            let members = [CONSUMER_PATH, PROVIDER_PATH].map(|path| {
                let input = source(path);
                json!({"path": absolute(path), "origin": "project", "file_id": input.file_id,
                    "content_hash": input.content_hash})
            });
            let roots = [absolute(CONSUMER_PATH), absolute(PROVIDER_PATH)];
            let mut lookups = Vec::new();
            let mut programs = Vec::new();
            for profile in &request.profiles {
                let start = lookups.len();
                lookups.extend([profile.config_path.as_str(), CONSUMER_PATH, PROVIDER_PATH].map(|path| {
                    json!({"operation": "read_file", "path": absolute(path), "outcome": "present",
                        "content_hash": source(path).content_hash})
                }));
                let mut program = json!({"id": profile.id, "config_path": profile.config_path,
                    "effective_options": profile.options_overrides, "root_files": roots, "source_files": members,
                    "imports": [], "diagnostics": [], "configuration_diagnostics": [],
                    "lookup_start": start, "configuration_lookup_end": start + 1, "lookup_end": lookups.len(),
                    "export_equals_bindings": [class_guard]});
                if (profile.id == "first" || self.second_observes)
                    && let Some(row) = &alias
                {
                    program["umd_constructor_alias_bindings"] = json!([row]);
                }
                programs.push(program);
            }
            let response =
                serde_json::to_vec(&json!({"schema": "rootlight.typescript_program_result/1",
                "request_id": request.request_id, "compiler_version": request.compiler.version,
                "bundle_digest": request.compiler.bundle_digest, "scope": "compiler_program_only",
                "programs": programs, "lookups": lookups}))
                .unwrap();
            decode_typescript_program_result(request, &response, cancellation).unwrap();
            Ok(response)
        }
    }

    fn constructor_fixture() -> TempDir {
        let root = temporary();
        for (path, text) in [
            (
                "tsconfig.json",
                "{\"files\":[\"consumer.ts\",\"provider.d.ts\"],\"compilerOptions\":{\"noEmit\":true,\"noLib\":true}}",
            ),
            (CONSUMER_PATH, CONSTRUCTOR_SOURCE),
            (PROVIDER_PATH, DECLARATIONS),
        ] {
            fs::write(root.path().join(path), text).unwrap();
        }
        root
    }

    fn constructor_service(second_observes: Option<bool>) -> FirstSliceService {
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
                    Some(Arc::new(ConstructorProvider::new(second_observes))),
                    &Cancellation::new(),
                )
                .unwrap();
        }
        service
    }

    fn at_callee(document: &NormalizedIrDocument, role: OccurrenceRole) -> &OccurrenceRecord {
        occurrence_at(
            document,
            CONSUMER_PATH,
            CONSTRUCTOR_SOURCE.find("PublicKit").unwrap(),
            "PublicKit",
            role,
        )
    }

    fn constructor_gap<'a>(
        document: &'a NormalizedIrDocument,
        call: &OccurrenceRecord,
    ) -> &'a rootlight_ir::SkippedRegion {
        exactly_one(document.skipped_regions.iter().filter(|gap| {
            gap.domain == rootlight_ir::FactDomain::Relations
                && gap.reason == rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                && gap.detail == "ecmascript-constructor-binding-and-dispatch-unavailable"
                && gap.source == call.source
                && gap.provenance == call.provenance
        }))
    }

    fn inspect_constructor(
        document: &NormalizedIrDocument,
        provider: &str,
        selected: bool,
        class_selected: bool,
    ) -> serde_json::Value {
        let reference = at_callee(document, OccurrenceRole::Reference);
        let call = at_callee(document, OccurrenceRole::CallSite);
        assert_ne!(reference.id, call.id);
        assert_eq!(reference.source, call.source);
        assert_eq!(call.syntax_kind, "typescript.unproved_constructor.call");
        assert_eq!(
            call.target,
            OccurrenceTarget::Unresolved {
                text_hash: call.syntactic_text_hash
            }
        );
        assert_eq!(call.evidence.source.as_ref(), Some(&call.source));
        let parser = exactly_one(
            document
                .provenance
                .iter()
                .filter(|row| row.id == call.provenance),
        );
        assert_eq!(parser.producer_kind, rootlight_ir::ProducerKind::Parser);
        assert_eq!(parser.producer.name(), "rootlight-first-slice-treesitter");
        assert_eq!(parser.tier, AnalysisTier::TierD);
        assert_eq!(parser.rule, None);
        let gap = constructor_gap(document, call);
        assert_eq!(gap.evidence.source.as_ref(), Some(&call.source));
        assert!(gap.evidence.derivation.is_empty());
        assert!(!document.relations.iter().any(|edge| {
            matches!(
                edge.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            ) || edge.subject == RelationEndpoint::Occurrence(call.id)
                || edge.object == RelationEndpoint::Occurrence(call.id)
        }));
        let alias = if provider.contains(ALIAS) {
            "PublicKit"
        } else {
            "PublicKjt"
        };
        let declaration = occurrence_at(
            document,
            PROVIDER_PATH,
            provider.find("export as namespace ").unwrap() + "export as namespace ".len(),
            alias,
            OccurrenceRole::Definition,
        );
        let class = occurrence_at(
            document,
            PROVIDER_PATH,
            provider.find(LOCAL_CLASS).unwrap() + "declare class ".len(),
            "InternalKit",
            OccurrenceRole::Definition,
        );
        let namespace = occurrence_at(
            document,
            PROVIDER_PATH,
            provider.find(LOCAL_SPACE).unwrap() + "declare namespace ".len(),
            "InternalKit",
            OccurrenceRole::Definition,
        );
        let (
            OccurrenceTarget::Resolved { symbol: export_id },
            OccurrenceTarget::Resolved { symbol: class_id },
            OccurrenceTarget::Resolved {
                symbol: namespace_id,
            },
        ) = (&declaration.target, &class.target, &namespace.target)
        else {
            panic!("all three actual written declarations remain defined");
        };
        let export = entity(document, *export_id);
        assert_eq!(
            (export.kind, export.canonical_name.as_str()),
            (EntityKind::Export, alias)
        );
        assert_eq!(entity(document, *class_id).kind, EntityKind::Class);
        assert_eq!(entity(document, *namespace_id).kind, EntityKind::Namespace);
        assert_ne!(export_id, class_id);
        assert_ne!(export_id, namespace_id);
        assert_eq!(export.container, entity(document, *class_id).container);
        let Some(ContainerRef::Entity(module)) = export.container else {
            panic!("the global Export retains its provider Module");
        };
        assert_eq!(entity(document, module).kind, EntityKind::Module);
        let local = occurrence_at(
            document,
            PROVIDER_PATH,
            provider.find(LOCAL_EXPORT).unwrap() + "export = ".len(),
            "InternalKit",
            OccurrenceRole::Reference,
        );
        if class_selected {
            assert_eq!(
                local.target,
                OccurrenceTarget::Resolved { symbol: *class_id }
            );
        }
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && (edge.subject == RelationEndpoint::Occurrence(reference.id)
                        || edge.evidence.source.as_ref() == Some(&reference.source))
            })
            .collect::<Vec<_>>();
        if selected {
            assert_eq!(alias, "PublicKit");
            assert_eq!(
                reference.target,
                OccurrenceTarget::Resolved { symbol: *export_id }
            );
            let [edge] = edges.as_slice() else {
                panic!("the written Reference has one Export edge: {edges:?}");
            };
            assert_eq!(edge.subject, RelationEndpoint::Occurrence(reference.id));
            assert_eq!(edge.object, RelationEndpoint::Entity(*export_id));
            assert_eq!(edge.evidence.source.as_ref(), Some(&reference.source));
            assert_eq!(edge.provenance, reference.provenance);
            let producer = exactly_one(
                document
                    .provenance
                    .iter()
                    .filter(|row| row.id == reference.provenance),
            );
            assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Rule);
            assert!(producer.rule.is_some());
        } else {
            assert_eq!(
                reference.target,
                OccurrenceTarget::Unresolved {
                    text_hash: reference.syntactic_text_hash
                }
            );
            assert!(edges.is_empty());
        }
        json!({"reference": geometry(document, reference), "call": geometry(document, call),
            "gap": {"source": written(document, &gap.source), "evidence": written(document, gap.evidence.source.as_ref().unwrap()),
                "domain": gap.domain, "reason": gap.reason, "detail": gap.detail},
            "export_definition": geometry(document, declaration), "class_definition": geometry(document, class),
            "namespace_definition": geometry(document, namespace), "selected": selected})
    }

    fn constructor_generation(
        service: &FirstSliceService,
        generation: GenerationId,
        provider: &str,
        selected: bool,
        class_selected: bool,
    ) -> serde_json::Value {
        inspect_constructor(
            service
                .loaded_generation_snapshot(generation)
                .unwrap()
                .document(),
            provider,
            selected,
            class_selected,
        )
    }

    #[test]
    fn umd_constructor_alias_reference_targets_the_export_and_preserves_unproved_dispatch() {
        let root = constructor_fixture();
        let mut plain = constructor_service(None);
        let native_generation = index(&mut plain, &root);
        let before = constructor_generation(&plain, native_generation, DECLARATIONS, false, false);
        let mut configured = constructor_service(Some(true));
        let first = index(&mut configured, &root);
        let selected = constructor_generation(&configured, first, DECLARATIONS, true, true);
        for field in [
            "reference",
            "call",
            "gap",
            "export_definition",
            "class_definition",
            "namespace_definition",
        ] {
            assert_eq!(selected[field], before[field], "{field}");
        }
        assert_eq!(index(&mut configured, &root), first);
        let document = configured
            .loaded_generation_snapshot(first)
            .unwrap()
            .document()
            .clone();
        let exact_call = at_callee(&document, OccurrenceRole::CallSite).clone();
        let exact_gap = constructor_gap(&document, &exact_call).clone();
        let selected_provenance = at_callee(&document, OccurrenceRole::Reference).provenance;
        let context =
            rootlight_resolve::ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED));
        let cancellation = Cancellation::new();
        let engine = rootlight_resolve::ResolutionEngine::new(
            rootlight_resolve::ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, 1)
                .unwrap(),
        );
        let (withdrawn, work) = engine
            .apply_document_bounded(document, context, &cancellation)
            .unwrap();
        assert!(!work.fits());
        assert_eq!(
            inspect_constructor(&withdrawn, DECLARATIONS, false, false),
            before
        );
        assert_eq!(at_callee(&withdrawn, OccurrenceRole::CallSite), &exact_call);
        assert!(withdrawn.skipped_regions.contains(&exact_gap));
        assert_ne!(
            at_callee(&withdrawn, OccurrenceRole::Reference).provenance,
            selected_provenance
        );
        let (reapplied, work) = rootlight_resolve::ResolutionEngine::default()
            .apply_document_bounded(withdrawn, context, &cancellation)
            .unwrap();
        assert!(work.fits());
        assert_eq!(
            inspect_constructor(&reapplied, DECLARATIONS, true, true),
            selected
        );
        assert_eq!(at_callee(&reapplied, OccurrenceRole::CallSite), &exact_call);
        assert!(reapplied.skipped_regions.contains(&exact_gap));

        let changed_source = DECLARATIONS.replace(ALIAS, RENAMED_ALIAS);
        assert_eq!(DECLARATIONS.len(), changed_source.len());
        assert_eq!(
            DECLARATIONS
                .bytes()
                .zip(changed_source.bytes())
                .filter(|(a, b)| a != b)
                .count(),
            1
        );
        let provider_path = root.path().join(PROVIDER_PATH);
        fs::write(&provider_path, &changed_source).unwrap();
        let changed = index(&mut configured, &root);
        let edited = constructor_generation(&configured, changed, &changed_source, false, true);
        assert_eq!(edited["reference"], before["reference"]);
        assert_eq!(edited["call"], selected["call"]);
        assert_eq!(edited["gap"], selected["gap"]);
        let mut fresh_edit = constructor_service(Some(true));
        let fresh_changed = index(&mut fresh_edit, &root);
        assert_eq!(
            edited,
            constructor_generation(&fresh_edit, fresh_changed, &changed_source, false, true)
        );
        fs::write(provider_path, DECLARATIONS).unwrap();
        let restored = index(&mut configured, &root);
        assert_eq!(
            selected,
            constructor_generation(&configured, restored, DECLARATIONS, true, true)
        );
        assert_eq!(index(&mut configured, &root), restored);
        let mut fresh_restore = constructor_service(Some(true));
        let fresh_restored = index(&mut fresh_restore, &root);
        assert_eq!(
            selected,
            constructor_generation(&fresh_restore, fresh_restored, DECLARATIONS, true, true)
        );
    }

    #[test]
    fn umd_constructor_alias_reference_requires_every_applicable_profile() {
        let root = constructor_fixture();
        let mut plain = constructor_service(None);
        let native_generation = index(&mut plain, &root);
        let baseline =
            constructor_generation(&plain, native_generation, DECLARATIONS, false, false);
        let mut missing = constructor_service(Some(false));
        let generation = index(&mut missing, &root);
        assert_eq!(
            constructor_generation(&missing, generation, DECLARATIONS, false, true),
            baseline
        );
    }
}
