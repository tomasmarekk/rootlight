//! Receiver-call uncertainty must survive the final service resolver pass.
//! Real multi-file SDK analysis supplies namespace proofs and runtime candidates;
//! the private in-process seam does not qualify native process isolation.

use super::*;
use rootlight_ir::{ContainerRef, CoverageStatus, FactDomain};
use std::sync::atomic::{AtomicUsize, Ordering};

struct SourceMemberCallsProject {
    calls: Arc<AtomicUsize>,
    producer_name: &'static str,
}

pub(crate) fn source_project(calls: Arc<AtomicUsize>) -> Arc<dyn FirstSliceProjectAnalyzer> {
    Arc::new(SourceMemberCallsProject {
        calls,
        producer_name: "rootlight-member-calls-test",
    })
}

impl FirstSliceProjectAnalyzer for SourceMemberCallsProject {
    fn provider_identity(&self) -> ContentHash {
        content_hash(b"source-backed-ecmascript-member-calls-test")
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        use rootlight_adapter_sdk::{
            AnalysisUnitId, BuildTargetId, EncodingId, GenerationBoundSnapshot, LanguageId,
            MemoryAdmissionPolicy, ParseProvider, ProjectAnalysisLimits, ProjectSourceInput,
            execute_project_analysis,
        };

        cancellation
            .check()
            .map_err(|error| FirstSliceProjectAnalysisError::Cancelled(error.reason()))?;
        self.calls.fetch_add(1, Ordering::Relaxed);
        let language = match request.language() {
            "typescript" => SemanticProjectLanguage::TypeScript,
            "javascript" => SemanticProjectLanguage::JavaScript,
            _ => return Err(FirstSliceProjectAnalysisError::Analysis),
        };
        let snapshots = request
            .inputs()
            .iter()
            .map(|input| {
                SourceSnapshot::from_persisted(
                    request.repository(),
                    RelativePath::parse(Path::new(input.path())).unwrap(),
                    input.file(),
                    input.content_hash(),
                    input.source().to_vec(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let sources = request
            .inputs()
            .iter()
            .map(|input| {
                SourceRef::new(
                    request.repository(),
                    request.generation(),
                    SourceSpan::new(
                        input.file(),
                        0,
                        u64::try_from(input.source().len()).unwrap(),
                    )
                    .unwrap(),
                    input.content_hash(),
                    None,
                )
            })
            .collect::<Vec<_>>();
        let mut inputs = snapshots
            .iter()
            .zip(&sources)
            .zip(request.inputs())
            .map(|((snapshot, source), input)| {
                ProjectSourceInput::new(
                    GenerationBoundSnapshot::new(snapshot, source).unwrap(),
                    LanguageId::new(request.language()).unwrap(),
                    EncodingId::utf8(),
                    input.generated(),
                    input.origins().to_vec(),
                )
            })
            .collect::<Vec<_>>();
        inputs.sort_unstable_by(|left, right| {
            left.source()
                .path()
                .identity_bytes()
                .cmp(right.source().path().identity_bytes())
        });
        let parser = TreeSitterProvider::new(parser_config(64 * 1024).unwrap()).unwrap();
        let limits =
            provider_analysis_limits(&analysis_limits(64 * 1024).unwrap(), parser.capabilities())
                .unwrap()
                .with_project_limits(
                    ProjectAnalysisLimits::new(
                        16,
                        1024 * 1024,
                        64 * 1024,
                        128,
                        512 * 1024,
                        1024,
                        1024,
                    )
                    .unwrap(),
                );
        let context = BuildContextIdentity::new(request.build_context());
        let config = content_hash(request.context_manifest());
        let analyzer = rootlight_adapters::SemanticProjectAnalyzer::new(
            language,
            Arc::new(parser),
            ProducerIdentity::new(self.producer_name, "1.0.0", config).unwrap(),
            self.provider_identity(),
            context,
        )
        .unwrap();
        let sdk_request = rootlight_adapter_sdk::ProjectAnalysisRequest::new(
            AnalysisUnitId::new("fixture.member-calls").unwrap(),
            BuildTargetId::new("//fixture:member-calls").unwrap(),
            context,
            config,
            request.context_manifest(),
            inputs,
            AnalysisTier::TierB,
            &limits,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &sdk_request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            cancellation,
        )
        .map_err(|error| match error {
            AdapterError::Cancelled { reason } => FirstSliceProjectAnalysisError::Cancelled(reason),
            _ => FirstSliceProjectAnalysisError::Analysis,
        })?;
        Ok(FirstSliceProjectAnalysis::new(
            output.document().clone(),
            true,
        ))
    }
}

fn authored_span(file: FileId, source: &str, text: &str) -> SourceSpan {
    let start = source.find(text).unwrap();
    assert_eq!(
        source.match_indices(text).count(),
        1,
        "unique authored source"
    );
    SourceSpan::new(
        file,
        u64::try_from(start).unwrap(),
        u64::try_from(start + text.len()).unwrap(),
    )
    .unwrap()
}

fn physical_entity(
    document: &NormalizedIrDocument,
    span: SourceSpan,
    kind: EntityKind,
) -> &EntityRecord {
    let matches = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == kind
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span() == span)
        })
        .collect::<Vec<_>>();
    let [entity] = matches.as_slice() else {
        panic!("one physical {kind:?} at {span:?}: {matches:?}")
    };
    entity
}

fn call_at(document: &NormalizedIrDocument, span: SourceSpan) -> &rootlight_ir::OccurrenceRecord {
    let matches = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite && site.source.span() == span)
        .collect::<Vec<_>>();
    let [site] = matches.as_slice() else {
        panic!("one call at {span:?}: {matches:?}")
    };
    site
}

fn target_edges(
    document: &NormalizedIrDocument,
    site: &rootlight_ir::OccurrenceRecord,
    predicate: RelationPredicate,
) -> BTreeSet<SymbolId> {
    let edges = document
        .relations
        .iter()
        .filter(|edge| {
            edge.subject == RelationEndpoint::Occurrence(site.id) && edge.predicate == predicate
        })
        .collect::<Vec<_>>();
    let targets = edges
        .iter()
        .map(|edge| {
            assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
            let RelationEndpoint::Entity(target) = edge.object else {
                panic!("entity target")
            };
            target
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(edges.len(), targets.len(), "no duplicate target edges");
    targets
}

#[test]
fn conditional_callable_uses_preserve_the_binding_without_claiming_dispatch() {
    const PROVIDER: &str = r#"
export function first() { return 1; }
export function second() { return 2; }
export const configured = Date.now() ? first : second;
"#;
    const CLIENT: &str = r#"
import { configured } from './provider';
export function run(flag: boolean) {
    const local = flag ? configured : () => 3;
    local();
    configured();
    const direct = () => 4;
    direct();
}
"#;
    let directory = durable_test_tempdir();
    let client = directory.path().join("client.ts");
    fs::write(directory.path().join("provider.ts"), PROVIDER).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(SourceMemberCallsProject {
            calls: Arc::clone(&calls),
            producer_name: "rootlight-project-semantics",
        })),
    )
    .unwrap();
    let updated = CLIENT.replace("flag ? configured : () => 3", "() => 3");
    let mut last_generation = None;
    for (source, local_is_conditional) in [(CLIENT, true), (&updated, false), (CLIENT, true)] {
        fs::write(&client, source).unwrap();
        let receipt = service
            .index_repository_with_mode(directory.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert_ne!(last_generation, Some(receipt.generation));
        last_generation = Some(receipt.generation);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == "client.ts")
            .unwrap();
        assert_eq!(file.content_hash, content_hash(source.as_bytes()));
        for (written, uncertain) in [
            ("local", local_is_conditional),
            ("configured", true),
            ("direct", false),
        ] {
            let start = source.rfind(&format!("{written}();")).unwrap();
            let span =
                SourceSpan::new(file.id, start as u64, (start + written.len()) as u64).unwrap();
            let site = call_at(document, span);
            let edges = target_edges(document, site, RelationPredicate::Calls);
            assert!(document.occurrences.iter().any(|entry| {
                entry.source.span() == span
                    && entry.role == OccurrenceRole::Read
                    && matches!(entry.target, OccurrenceTarget::Resolved { .. })
            }));
            if uncertain {
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                    "{site:?}"
                );
                assert!(edges.is_empty());
                assert!(document.relations.iter().all(|edge| {
                    edge.predicate != RelationPredicate::Calls
                        || edge.evidence.source.as_ref() != Some(&site.source)
                }));
                assert!(document.provenance.iter().any(|entry| {
                    entry.id == site.provenance
                        && entry.rule.as_deref()
                            == Some("typescript.conditional-call-target-unavailable/1")
                }));
            } else {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("direct callable retains the target: {site:?}");
                };
                assert_eq!(edges, BTreeSet::from([symbol]));
            }
        }
        let no_op = service
            .index_repository_with_mode(directory.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert_eq!(receipt.generation, no_op.generation);
    }
    assert!(calls.load(Ordering::Relaxed) > 0);
}

fn written_closure(
    document: &NormalizedIrDocument,
    file: FileId,
    source: &str,
    text: &str,
) -> SymbolId {
    let start = u64::try_from(source.find(text).unwrap()).unwrap();
    let end = start + u64::try_from(text.len()).unwrap();
    let span = SourceSpan::new(file, start, end).unwrap();
    let closures = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Closure
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span() == span)
        })
        .collect::<Vec<_>>();
    let [closure] = closures.as_slice() else {
        panic!("one exact written function initializer: {closures:?}");
    };
    closure.id
}

#[test]
fn parameter_calls_keep_lexical_identity_and_withhold_exact_runtime_edges() {
    const SOURCE: &str = "export function invoke(handle: () => number) { return handle(); }\n";
    const EDITED: &str = "export function invoke() { const handle = () => 1; return handle(); }\n";
    let directory = durable_test_tempdir();
    let path = directory.path().join("caller.ts");
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(SourceMemberCallsProject {
            calls: Arc::clone(&calls),
            producer_name: "rootlight-project-semantics",
        })),
    )
    .unwrap();
    for (source, parameter) in [(SOURCE, true), (EDITED, false), (SOURCE, true)] {
        fs::write(&path, source).unwrap();
        let receipt = service
            .index_repository_with_mode(directory.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|file| file.path == "caller.ts")
            .unwrap()
            .id;
        let begin = source.find("return handle()").unwrap() + "return ".len();
        let site_span =
            SourceSpan::new(file, begin as u64, (begin + "handle".len()) as u64).unwrap();
        let target = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == "handle"
                    && entity.kind
                        == if parameter {
                            EntityKind::Parameter
                        } else {
                            EntityKind::Variable
                        }
            })
            .unwrap();
        for (role, predicate) in [
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
            (OccurrenceRole::Read, RelationPredicate::Reads),
        ] {
            let site = document
                .occurrences
                .iter()
                .find(|site| site.role == role && site.source.span() == site_span)
                .unwrap();
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: target.id }
            );
            let edges = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(site.id)
                        && edge.predicate == predicate
                })
                .collect::<Vec<_>>();
            let [edge] = edges.as_slice() else {
                panic!("one exact {role:?} relationship: {edges:?}");
            };
            assert_eq!(edge.object, RelationEndpoint::Entity(target.id));
            let expected = if role == OccurrenceRole::Read {
                SourceSpan::new(file, begin as u64, (begin + "handle()".len()) as u64).unwrap()
            } else {
                site_span
            };
            assert_eq!(
                site.evidence.source.as_ref().map(SourceRef::span),
                Some(expected)
            );
            assert_eq!(edge.evidence.source, site.evidence.source);
        }
        let call = call_at(document, site_span);
        if parameter {
            assert!(
                matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                "{call:?}"
            );
            assert!(document.relations.iter().all(|edge| {
                edge.predicate != RelationPredicate::Calls
                    || edge.evidence.source.as_ref() != Some(&call.source)
            }));
            assert!(document.provenance.iter().any(|entry| {
                entry.id == call.provenance
                    && entry.rule.as_deref()
                        == Some("typescript.parameter-call-target-unavailable/1")
            }));
        } else {
            let runtime = written_closure(document, file, source, "() => 1");
            assert_eq!(call.target, OccurrenceTarget::Resolved { symbol: runtime });
            assert_eq!(
                target_edges(document, call, RelationPredicate::Calls),
                BTreeSet::from([runtime])
            );
        }
        assert_eq!(
            receipt.generation,
            service
                .index_repository_with_mode(
                    directory.path(),
                    FirstSliceIndexMode::Deep,
                    &deadline()
                )
                .unwrap()
                .generation
        );
    }
    assert!(calls.load(Ordering::Relaxed) > 0);
}

#[test]
fn member_calls_preserve_receiver_candidates_after_final_resolution() {
    for (language, extension) in [("typescript", "ts"), ("javascript", "js")] {
        for (constructor, member, prefix) in
            [("Factory", "create", ""), ("Builder", "build", "// λ😀\n")]
        {
            let factory_method = format!("static {member}() {{ return 1; }}");
            let other_method = format!("{member}() {{ return 2; }}");
            let free_function = format!("function {member}() {{ return 3; }}");
            let provider = format!(
                "{prefix}export default class {constructor} {{ {factory_method} }}\nexport class Other {{ {other_method} }}\nexport {free_function}\n"
            );
            let receiver_callee = format!("{constructor}.{member}");
            let namespace_callee = format!("Space.{member}");
            let caller_body = format!(
                "function run() {{ {receiver_callee}(); {namespace_callee}(); direct(); }}"
            );
            let direct_body = "function direct() { return 0; }";
            let client = format!(
                "{prefix}import {constructor} from './factory';\nimport * as Space from './factory';\n{direct_body}\nexport {caller_body}\n"
            );
            let directory = durable_test_tempdir();
            let client_path = format!("client.{extension}");
            let provider_path = format!("factory.{extension}");
            fs::write(directory.path().join(&client_path), &client).unwrap();
            fs::write(directory.path().join(&provider_path), &provider).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let mut service = FirstSliceService::new_with_storage(
                4,
                MAX_RETAINED_SOURCE_BYTES,
                None,
                Some(source_project(calls.clone())),
            )
            .unwrap();
            let receipt = service
                .index_repository_with_mode(
                    directory.path(),
                    FirstSliceIndexMode::Deep,
                    &deadline(),
                )
                .unwrap();
            assert!(
                calls.load(Ordering::Relaxed) > 0,
                "real project frontend ran"
            );
            assert!(
                receipt
                    .diagnostics
                    .iter()
                    .all(|diagnostic| !diagnostic.code.ends_with("-fallback")),
                "TypeScript project analysis must complete without fallback"
            );
            let snapshot = service
                .loaded_generation_snapshot(receipt.generation)
                .unwrap();
            let document = snapshot.document();
            assert_eq!(document.files.len(), 2);
            let client_file = document
                .files
                .iter()
                .find(|file| file.path == client_path)
                .unwrap();
            let provider_file = document
                .files
                .iter()
                .find(|file| file.path == provider_path)
                .unwrap();
            assert_eq!(client_file.content_hash, content_hash(client.as_bytes()));
            assert_eq!(
                provider_file.content_hash,
                content_hash(provider.as_bytes())
            );
            let expected_methods = [&factory_method, &other_method].map(|text| {
                physical_entity(
                    document,
                    authored_span(provider_file.id, &provider, text),
                    EntityKind::Method,
                )
            });
            let expected_candidates = expected_methods
                .iter()
                .map(|entity| entity.id)
                .collect::<BTreeSet<_>>();
            assert_eq!(expected_candidates.len(), 2);
            let free = physical_entity(
                document,
                authored_span(provider_file.id, &provider, &free_function),
                EntityKind::Function,
            );
            let owner = physical_entity(
                document,
                authored_span(client_file.id, &client, &caller_body),
                EntityKind::Function,
            );
            let direct = physical_entity(
                document,
                authored_span(client_file.id, &client, direct_body),
                EntityKind::Function,
            );
            let Some(ContainerRef::Entity(module)) = owner.container else {
                panic!("written caller Module owner")
            };
            let module = document
                .entities
                .iter()
                .find(|entity| entity.id == module)
                .unwrap();
            assert_eq!(module.kind, EntityKind::Module);
            assert_eq!(
                module.evidence.source.as_ref().unwrap().span(),
                SourceSpan::new(client_file.id, 0, u64::try_from(client.len()).unwrap()).unwrap()
            );
            assert_eq!(
                module.evidence.source.as_ref().unwrap().content_hash(),
                content_hash(client.as_bytes())
            );
            assert_eq!(
                owner.evidence.source.as_ref().unwrap().repository(),
                document.repository
            );
            assert_eq!(
                owner.evidence.source.as_ref().unwrap().generation(),
                document.generation
            );
            for (method, written) in expected_methods
                .iter()
                .zip([&factory_method, &other_method])
            {
                let Some(ContainerRef::Entity(container)) = method.container else {
                    panic!("written class owner")
                };
                let class = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == container)
                    .unwrap();
                assert_eq!(class.kind, EntityKind::Class);
                assert!(class.canonical_name == "Other" || class.canonical_name == constructor);
                assert_eq!(
                    class.evidence.source.as_ref().unwrap().span().file(),
                    provider_file.id
                );
                assert_eq!(
                    method.evidence.source.as_ref().unwrap().content_hash(),
                    content_hash(provider.as_bytes())
                );
                let name_start =
                    provider.find(written.as_str()).unwrap() + written.find(member).unwrap();
                let name_span = SourceSpan::new(
                    provider_file.id,
                    u64::try_from(name_start).unwrap(),
                    u64::try_from(name_start + member.len()).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition
                                && site.source.span() == name_span
                                && site.target == (OccurrenceTarget::Resolved { symbol: method.id })
                        })
                        .count(),
                    1,
                    "physical Method Definition survives composition"
                );
            }

            let namespace = call_at(
                document,
                authored_span(client_file.id, &client, &namespace_callee),
            );
            assert_eq!(
                namespace.target,
                OccurrenceTarget::Resolved { symbol: free.id }
            );
            assert_eq!(namespace.enclosing, Some(owner.id));
            assert_eq!(
                target_edges(document, namespace, RelationPredicate::Calls),
                BTreeSet::from([free.id])
            );
            assert!(
                target_edges(document, namespace, RelationPredicate::DispatchCandidate).is_empty()
            );
            let bare_start = client.rfind("direct()").unwrap();
            let bare = call_at(
                document,
                SourceSpan::new(
                    client_file.id,
                    u64::try_from(bare_start).unwrap(),
                    u64::try_from(bare_start + "direct".len()).unwrap(),
                )
                .unwrap(),
            );
            assert_eq!(
                bare.target,
                OccurrenceTarget::Resolved { symbol: direct.id }
            );
            assert_eq!(bare.enclosing, Some(owner.id));
            assert_eq!(
                target_edges(document, bare, RelationPredicate::Calls),
                BTreeSet::from([direct.id])
            );
            assert!(target_edges(document, bare, RelationPredicate::DispatchCandidate).is_empty());

            let receiver = call_at(
                document,
                authored_span(client_file.id, &client, &receiver_callee),
            );
            let OccurrenceTarget::Candidates {
                symbols,
                total_count,
                completeness,
            } = &receiver.target
            else {
                panic!("runtime receiver remains explicitly uncertain: {receiver:?}")
            };
            // These remain uncertain method-name candidates; neither is a proved
            // receiver implementation. A free function is outside that contract.
            assert_eq!(
                symbols.iter().copied().collect::<BTreeSet<_>>(),
                expected_candidates,
                "terminal spelling must not add a free Function"
            );
            assert_eq!(symbols.len(), 2);
            assert_eq!(*total_count, 2);
            assert_eq!(*completeness, CoverageStatus::Unknown);
            assert!(!symbols.contains(&free.id));
            assert_eq!(receiver.enclosing, Some(owner.id));
            assert_eq!(
                receiver.source.content_hash(),
                content_hash(client.as_bytes())
            );
            assert_eq!(
                receiver.syntactic_text_hash,
                content_hash(member.as_bytes())
            );
            assert_eq!(receiver.syntax_kind, format!("{language}.member_call.call"));
            assert_eq!(
                namespace.syntax_kind,
                format!("{language}.member_call.call")
            );

            assert_eq!(
                target_edges(document, receiver, RelationPredicate::DispatchCandidate),
                expected_candidates
            );
            assert!(
                !document
                    .relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Calls
                        && edge.evidence.source.as_ref() == Some(&receiver.source))
            );
            let gaps = document
                .skipped_regions
                .iter()
                .filter(|gap| {
                    gap.source == receiver.source
                        && gap.domain == FactDomain::Relations
                        && gap.detail == "ecmascript-member-call-target-unavailable"
                })
                .collect::<Vec<_>>();
            assert_eq!(
                gaps.len(),
                1,
                "imported runtime receiver retains its exact gap"
            );
            assert_eq!(gaps[0].evidence.source.as_ref(), Some(&receiver.source));
            assert_eq!(
                document
                    .skipped_regions
                    .iter()
                    .filter(|gap| gap.detail == "ecmascript-member-call-target-unavailable")
                    .count(),
                1,
                "no extra member-call gap at proved calls"
            );
        }
    }
}

#[test]
fn assigned_callable_alternatives_preserve_exact_lexical_effects_only() {
    const ORIGINAL: &str = concat!(
        "export function invoke(flag: boolean) {\n",
        "  let handle;\n",
        "  if (flag) { handle = () => 1; } else { handle = () => 2; }\n",
        "  return handle();\n",
        "}\n",
    );
    let edited = ORIGINAL.replace(
        "let handle;\n  if (flag) { handle = () => 1; } else { handle = () => 2; }",
        "const handle = () => 1;",
    );
    let temp = durable_test_tempdir();
    let path = temp.path().join("calls.ts");
    let tracked = Arc::new(AtomicUsize::new(0));
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(Arc::new(SourceMemberCallsProject {
            calls: Arc::clone(&tracked),
            producer_name: "rootlight-project-semantics",
        })),
    )
    .unwrap();
    let mut last = None;
    for (input, alternatives) in [(ORIGINAL, true), (edited.as_str(), false), (ORIGINAL, true)] {
        fs::write(&path, input).unwrap();
        let receipt = service
            .index_repository_with_mode(temp.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert_ne!(last, Some(receipt.generation));
        last = Some(receipt.generation);
        let snap = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let graph = snap.document();
        let file = graph
            .files
            .iter()
            .find(|row| row.path == "calls.ts")
            .unwrap()
            .id;
        let begin = u64::try_from(input.rfind("handle()").unwrap()).unwrap();
        let call = call_at(graph, SourceSpan::new(file, begin, begin + 6).unwrap());
        let target = graph
            .entities
            .iter()
            .find(|row| row.kind == EntityKind::Variable && row.canonical_name == "handle")
            .unwrap()
            .id;
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let lexical = graph
                .occurrences
                .iter()
                .find(|row| row.role == role && row.source == call.source)
                .unwrap();
            assert_eq!(
                lexical.target,
                OccurrenceTarget::Resolved { symbol: target }
            );
        }
        let edges = target_edges(graph, call, RelationPredicate::Calls);
        if alternatives {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            assert!(edges.is_empty());
            assert!(graph.relations.iter().all(|edge| {
                edge.predicate != RelationPredicate::Calls
                    || edge.evidence.source.as_ref() != Some(&call.source)
            }));
            let evidence = graph
                .provenance
                .iter()
                .find(|row| row.id == call.provenance)
                .unwrap();
            assert_eq!(
                evidence.rule.as_deref(),
                Some("typescript.assigned-callable-target-unavailable/1")
            );
            let writes = graph
                .occurrences
                .iter()
                .filter(|row| {
                    row.role == OccurrenceRole::Write
                        && row.target == (OccurrenceTarget::Resolved { symbol: target })
                })
                .collect::<Vec<_>>();
            assert_eq!(writes.len(), 2);
            for write in writes {
                assert!(
                    evidence
                        .derivation_parents
                        .contains(&FactRef::Fact(write.id))
                );
            }
        } else {
            let runtime = written_closure(graph, file, input, "() => 1");
            assert_eq!(call.target, OccurrenceTarget::Resolved { symbol: runtime });
            assert_eq!(edges, BTreeSet::from([runtime]));
        }
        assert_eq!(
            service
                .index_repository_with_mode(temp.path(), FirstSliceIndexMode::Deep, &deadline())
                .unwrap()
                .generation,
            receipt.generation,
        );
    }
    assert!(tracked.load(Ordering::Relaxed) > 0);
}

#[test]
fn written_instance_slot_links_class_and_arrow_members_across_source_edits() {
    const ORIGINAL: &str = concat!(
        "export class Receiver {\n",
        "  constructor() { this.payload = { size: 2 }; }\n",
        "  read() { return [1].map(() => this.payload.size); }\n",
        "  detach() { return function () { return this.payload; }; }\n",
        "  static read() { return this.payload; }\n",
        "}\n",
        "export class Conditional {\n",
        "  constructor(flag: boolean) { if (flag) this.payload = { size: 3 }; }\n",
        "  read() { return this.payload; }\n",
        "}\n"
    );
    let edited = ORIGINAL.replacen("this.payload =", "this.renamed =", 1);
    let temp = durable_test_tempdir();
    let path = temp.path().join("slots.ts");
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(source_project(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    let mut previous = None;
    for (input, initialized) in [(ORIGINAL, true), (edited.as_str(), false), (ORIGINAL, true)] {
        fs::write(&path, input).unwrap();
        let receipt = service
            .index_repository_with_mode(temp.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert_ne!(previous, Some(receipt.generation));
        previous = Some(receipt.generation);
        let snap = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snap.document();
        let file = doc
            .files
            .iter()
            .find(|row| row.path == "slots.ts")
            .unwrap()
            .id;
        let owner = doc
            .entities
            .iter()
            .find(|row| row.kind == EntityKind::Class && row.canonical_name == "Receiver")
            .unwrap();
        let fields = doc
            .entities
            .iter()
            .filter(|row| row.kind == EntityKind::Field && row.canonical_name == "payload")
            .collect::<Vec<_>>();
        let find = |begin: usize, role| {
            let at = u64::try_from(begin).unwrap();
            let candidates = doc
                .occurrences
                .iter()
                .filter(|row| {
                    row.file == file
                        && row.role == role
                        && row.source.span().start_byte() == at
                        && row.source.span().end_byte() == at + 7
                })
                .collect::<Vec<_>>();
            let [site] = candidates.as_slice() else {
                panic!("expected exactly one {role:?} at {at}: {candidates:?}");
            };
            *site
        };
        let arrow = input.find("this.payload.size").unwrap() + "this.".len();
        let expect = fields
            .first()
            .map(|field| OccurrenceTarget::Resolved { symbol: field.id });
        if initialized {
            let [field] = fields.as_slice() else {
                panic!("expected one physical instance slot: {fields:?}");
            };
            assert_eq!(field.container, Some(ContainerRef::Entity(owner.id)));
            let write = input.find("this.payload =").unwrap() + "this.".len();
            let definition = find(write, OccurrenceRole::Definition);
            assert_eq!(definition.evidence.source, field.evidence.source);
            assert_eq!(definition.target, expect.clone().unwrap());
            for (at, role, predicate) in [
                (write, OccurrenceRole::Write, RelationPredicate::Writes),
                (
                    write,
                    OccurrenceRole::Reference,
                    RelationPredicate::RefersTo,
                ),
                (arrow, OccurrenceRole::Read, RelationPredicate::Reads),
                (
                    arrow,
                    OccurrenceRole::Reference,
                    RelationPredicate::RefersTo,
                ),
            ] {
                let site = find(at, role);
                assert_eq!(site.target, expect.clone().unwrap());
                let edges = doc
                    .relations
                    .iter()
                    .filter(|row| {
                        row.subject == RelationEndpoint::Occurrence(site.id)
                            && row.predicate == predicate
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].object, RelationEndpoint::Entity(field.id));
                assert_eq!(edges[0].evidence.source, site.evidence.source);
            }
        } else {
            assert!(fields.is_empty());
            assert!(matches!(
                find(arrow, OccurrenceRole::Read).target,
                OccurrenceTarget::Unresolved { .. }
            ));
        }
        let other_receivers = input
            .match_indices("return this.payload;")
            .map(|(start, _)| start + "return this.".len())
            .collect::<Vec<_>>();
        assert_eq!(other_receivers.len(), 3);
        for at in other_receivers {
            for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
                assert!(matches!(
                    find(at, role).target,
                    OccurrenceTarget::Unresolved { .. }
                ));
            }
        }
        assert!(!doc.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && fields
                    .iter()
                    .any(|field| edge.object == RelationEndpoint::Entity(field.id))
        }));
    }
}

#[test]
fn lexical_values_keep_their_bindings_while_written_assignment_results_dispatch() {
    const PROVIDER: &str = concat!(
        "const receiver: Record<string, () => number> = {};\n",
        "function factory() { return () => 21; }\n",
        "export const test = Array.isArray;\n",
        "export const direct = (receiver.a = () => 11);\n",
        "export const forwarded = (receiver.b = factory());\n",
        "export function local() { test([]); direct(); forwarded(); }\n",
    );
    const ENTRY: &str = concat!(
        "import { test, direct, forwarded } from './provider';\n",
        "export function probe() { test([]); direct(); forwarded(); }\n",
    );
    let edited = PROVIDER.replace("Array.isArray", "() => true");
    let temp = durable_test_tempdir();
    let provider = temp.path().join("provider.ts");
    fs::write(temp.path().join("entry.ts"), ENTRY).unwrap();
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(source_project(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    for (input, builtin) in [(PROVIDER, true), (edited.as_str(), false), (PROVIDER, true)] {
        fs::write(&provider, input).unwrap();
        let reply = service
            .index_repository_with_mode(temp.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let graph = service
            .loaded_generation_snapshot(reply.generation)
            .unwrap();
        let doc = graph.document();
        let files = |path| doc.files.iter().find(|row| row.path == path).unwrap().id;
        let written_target = |expression: &str| {
            let at = u64::try_from(input.find(expression).unwrap()).unwrap();
            let end = at + u64::try_from(expression.len()).unwrap();
            physical_entity(
                doc,
                SourceSpan::new(files("provider.ts"), at, end).unwrap(),
                EntityKind::Closure,
            )
            .id
        };
        for (file, source) in [("entry.ts", ENTRY), ("provider.ts", input)] {
            let callee = |name: &str| {
                let latest = source.rfind(&format!("{name}(")).unwrap();
                let start = u64::try_from(latest).unwrap();
                let end = start + u64::try_from(name.len()).unwrap();
                call_at(doc, SourceSpan::new(files(file), start, end).unwrap())
            };
            for (name, expression) in [("direct", "() => 11"), ("forwarded", "() => 21")] {
                let call = callee(name);
                let target = written_target(expression);
                assert_eq!(call.target, OccurrenceTarget::Resolved { symbol: target });
                assert_eq!(
                    target_edges(doc, call, RelationPredicate::Calls),
                    BTreeSet::from([target])
                );
            }
            let call = callee("test");
            let variable = doc
                .entities
                .iter()
                .find(|row| {
                    row.kind == EntityKind::Variable
                        && row.canonical_name == "test"
                        && row
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|s| s.span().file() == files("provider.ts"))
                })
                .unwrap()
                .id;
            for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
                let lexical = doc
                    .occurrences
                    .iter()
                    .find(|row| row.role == role && row.source == call.source)
                    .unwrap();
                let OccurrenceTarget::Resolved { symbol } = lexical.target else {
                    panic!("the physical lexical {role:?} remains resolved");
                };
                if role == OccurrenceRole::Read && file == "entry.ts" {
                    assert!(
                        doc.entities
                            .iter()
                            .any(|e| e.id == symbol && e.kind == EntityKind::Import)
                    );
                } else {
                    assert_eq!(symbol, variable);
                }
            }
            if builtin {
                assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
                assert!(target_edges(doc, call, RelationPredicate::Calls).is_empty());
                assert!(doc.provenance.iter().any(|row| {
                    row.id == call.provenance
                        && row.rule.as_deref()
                            == Some("typescript.lexical-value-dispatch-unknown/1")
                }));
            } else {
                let target = written_target("() => true");
                assert_eq!(call.target, OccurrenceTarget::Resolved { symbol: target });
                assert_eq!(
                    target_edges(doc, call, RelationPredicate::Calls),
                    BTreeSet::from([target])
                );
            }
        }
    }
}

#[test]
fn captured_callbacks_keep_lexical_effects_and_offer_the_written_dispatch_candidate() {
    const FACTORY: &str = r#"
function result(value: number) { return value; }
export const literal = [() => 27];
export function create(feed: (skip: () => number, chosen: () => number) => void) {
    feed(() => result(11), () => 21);
}
"#;
    const USE: &str = r#"
import { create } from './provider';
export function probe() {
    let dispatch: () => number;
    create((skip, chosen) => {
        const save = () => { dispatch = chosen; };
        save();
    });
    dispatch!();
}
"#;
    let temp = durable_test_tempdir();
    let provider = temp.path().join("provider.ts");
    let entry = temp.path().join("entry.ts");
    let other_target = FACTORY.replace("() => 21", "() => result(41)");
    let replaced_parameter = USE.replace("const save", "chosen = () => 34; const save");
    let another_write = USE.replace("dispatch!()", "dispatch = () => 17; dispatch!()");
    let replaced_factory =
        FACTORY.replace("feed(() =>", "feed = (_skip, _chosen) => {}; feed(() =>");
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(source_project(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    for (provider_source, source, expected) in [
        (FACTORY, USE, Some("() => 21")),
        (other_target.as_str(), USE, Some("() => result(41)")),
        (FACTORY, replaced_parameter.as_str(), None),
        (FACTORY, another_write.as_str(), None),
        (replaced_factory.as_str(), USE, None),
        (FACTORY, USE, Some("() => 21")),
    ] {
        fs::write(&provider, provider_source).unwrap();
        fs::write(&entry, source).unwrap();
        let reply = service
            .index_repository_with_mode(temp.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let graph = service
            .loaded_generation_snapshot(reply.generation)
            .unwrap();
        let doc = graph.document();
        let file = |path| doc.files.iter().find(|row| row.path == path).unwrap().id;
        physical_entity(
            doc,
            authored_span(file("provider.ts"), provider_source, "() => 27"),
            EntityKind::Closure,
        );
        let operand = authored_span(file("entry.ts"), source, "dispatch!");
        let call = call_at(doc, operand);
        let variable = physical_entity(
            doc,
            authored_span(file("entry.ts"), source, "dispatch: () => number"),
            EntityKind::Variable,
        );
        let name =
            SourceSpan::new(operand.file(), operand.start_byte(), operand.end_byte() - 1).unwrap();
        for (role, predicate) in [
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
            (OccurrenceRole::Read, RelationPredicate::Reads),
        ] {
            let lexical = doc
                .occurrences
                .iter()
                .find(|row| row.role == role && row.source.span() == name)
                .unwrap();
            assert_eq!(
                lexical.target,
                OccurrenceTarget::Resolved {
                    symbol: variable.id
                }
            );
            let edges = doc
                .relations
                .iter()
                .filter(|edge| edge.subject == RelationEndpoint::Occurrence(lexical.id))
                .collect::<Vec<_>>();
            let [edge] = edges.as_slice() else {
                panic!("one lexical edge at {name:?}")
            };
            assert_eq!(edge.predicate, predicate);
            assert_eq!(edge.object, RelationEndpoint::Entity(variable.id));
            assert_eq!(edge.evidence.source, lexical.evidence.source);
        }
        assert!(target_edges(doc, call, RelationPredicate::Calls).is_empty());
        if let Some(expected) = expected {
            let body = authored_span(file("provider.ts"), provider_source, expected);
            let callable = physical_entity(doc, body, EntityKind::Closure);
            assert_eq!(
                call.target,
                OccurrenceTarget::Candidates {
                    symbols: vec![callable.id],
                    total_count: 1,
                    completeness: CoverageStatus::Unknown,
                }
            );
            assert_eq!(
                target_edges(doc, call, RelationPredicate::DispatchCandidate),
                BTreeSet::from([callable.id])
            );
            assert!(doc.provenance.iter().any(|row| {
                row.id == call.provenance
                    && row.rule.as_deref() == Some("typescript.written-captured-callback/1")
                    && row
                        .evidence_sources
                        .iter()
                        .any(|source| source.span() == body)
            }));
        } else {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            assert!(target_edges(doc, call, RelationPredicate::DispatchCandidate).is_empty());
        }
    }
}

#[test]
fn written_array_slots_follow_getters_across_factories_without_claiming_dispatch() {
    const FACTORY: &str = r#"
function consume(instance: object, key: string, value: unknown) {}
function install(instance: object, key: string, value?: unknown) {
    Object.defineProperty(instance, key, {
        get: function storedGetter() {
            const result = Math.random() > 0.1 ? value : undefined;
            return result === null ? 0 : result;
        },
    });
}
function construct(value: unknown, mode: number) {
    if (mode === 1) { return value; }
    const result = {};
    consume(result, 'proof', install(result, 'items', value));
    return result;
}
export function wrapper(value?: unknown) { return construct(value, 0); }
"#;
    const USE: &str = r#"
import { wrapper } from './provider';
export function exercise() {
    const values = [1,, () => 21];
    const record = wrapper(values);
    record.items[2]();
}
"#;
    let temp = durable_test_tempdir();
    let provider = temp.path().join("provider.ts");
    let entry = temp.path().join("entry.ts");
    let changed = USE.replace("() => 21", "() => 52");
    let spread = USE.replace("1,,", "...[1, 2],");
    let overloaded = FACTORY.replace(
        "export function wrapper(value?: unknown) {",
        concat!(
            "export function wrapper<T>(value: T): { items: T };\n",
            "export function wrapper(): { items: undefined };\n",
            "export function wrapper(value?: unknown) {",
        ),
    );
    let via_bridge = USE.replace("'./provider'", "'./bridge'");
    let signatures_end = overloaded
        .find("export function wrapper(value?: unknown)")
        .unwrap();
    let replaced_gate = FACTORY.replace("? value : undefined", "? 17 : undefined");
    let shadowed = FACTORY.replace(
        "    Object.defineProperty",
        "    const Object = { defineProperty() {} }; Object.defineProperty",
    );
    fs::write(
        temp.path().join("bridge.ts"),
        "export { wrapper } from './provider';",
    )
    .unwrap();
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(source_project(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    for (provider_source, source, expected) in [
        (FACTORY, USE, Some("() => 21")),
        (FACTORY, changed.as_str(), Some("() => 52")),
        (replaced_gate.as_str(), USE, None),
        (shadowed.as_str(), USE, None),
        (FACTORY, spread.as_str(), None),
        (FACTORY, USE, Some("() => 21")),
        (overloaded.as_str(), USE, Some("() => 21")),
        (overloaded.as_str(), via_bridge.as_str(), Some("() => 21")),
        (&overloaded[..signatures_end], via_bridge.as_str(), None),
    ] {
        fs::write(&provider, provider_source).unwrap();
        fs::write(&entry, source).unwrap();
        let reply = service
            .index_repository_with_mode(temp.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let graph = service
            .loaded_generation_snapshot(reply.generation)
            .unwrap();
        let doc = graph.document();
        let file = |path| doc.files.iter().find(|row| row.path == path).unwrap().id;
        let operand = authored_span(file("entry.ts"), source, "record.items[2]");
        let call = call_at(doc, operand);
        assert!(target_edges(doc, call, RelationPredicate::Calls).is_empty());
        if let Some(expected) = expected {
            let body = authored_span(file("entry.ts"), source, expected);
            let callable = physical_entity(doc, body, EntityKind::Closure);
            assert_eq!(
                call.target,
                OccurrenceTarget::Candidates {
                    symbols: vec![callable.id],
                    total_count: 1,
                    completeness: CoverageStatus::Unknown,
                }
            );
            assert_eq!(
                target_edges(doc, call, RelationPredicate::DispatchCandidate),
                BTreeSet::from([callable.id])
            );
            assert!(doc.provenance.iter().any(|row| {
                row.id == call.provenance
                    && row.rule.as_deref() == Some("typescript.written-indexed-accessor/1")
                    && row
                        .evidence_sources
                        .iter()
                        .any(|source| source.span() == body)
            }));
        } else {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            assert!(target_edges(doc, call, RelationPredicate::DispatchCandidate).is_empty());
        }
    }
}
