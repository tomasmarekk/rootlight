//! Relative native module imports retain physical source custody across updates.
//! The lifecycle keeps the importer unchanged while targets appear, disappear,
//! or become ambiguous, and distinguishes module selection from imported calls.

use super::*;
use rootlight_ir::{OccurrenceTarget, RelationEndpoint, TYPESCRIPT_MODULE_IMPORT_NAMESPACE};

mod assigned_module_calls;
mod explicit_reexports;
mod module_name_partitions;
mod returned_object_calls;

const IMPORTS: &str = "import { value } from './events';\nimport { alias } from 'v3/currentInstance';\nimport MagicString from 'magic-string';\nexport function run() { return value(); }\n";

struct PartitionedImportProject;

struct SourceBackedModuleNamesProject;

struct PartitionedRuntimeValuesProject;

impl FirstSliceProjectAnalyzer for PartitionedRuntimeValuesProject {
    fn provider_identity(&self) -> ContentHash {
        SourceBackedModuleNamesProject.provider_identity()
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        let frontend = SourceBackedModuleNamesProject;
        let (first, rest) = request.inputs().split_first().unwrap();
        let mut merged = frontend.analyze(
            FirstSliceProjectAnalysisRequest {
                inputs: std::slice::from_ref(first),
                ..request
            },
            cancellation,
        )?;
        for input in rest {
            let partition = frontend.analyze(
                FirstSliceProjectAnalysisRequest {
                    inputs: std::slice::from_ref(input),
                    ..request
                },
                cancellation,
            )?;
            for document in partition.into_parts().0 {
                merged.append_partition(document, true)?;
            }
        }
        let named_context = request
            .inputs()
            .iter()
            .filter(|input| matches!(input.path(), "client.ts" | "flags.ts"))
            .copied()
            .collect::<Vec<_>>();
        let names = frontend.analyze(
            FirstSliceProjectAnalysisRequest {
                inputs: &named_context,
                ..request
            },
            cancellation,
        )?;
        for document in names.into_parts().0 {
            merged.append_typescript_reexport_bindings(&document, true, cancellation)?;
        }
        Ok(merged)
    }
}

#[test]
fn typescript_runtime_values_recover_across_partitions_and_provider_edits() {
    const CLIENT: &str = concat!(
        "import Invoke from './forward';\n",
        "import { Color as Palette, marker as value, choose } from './flags';\n",
        "import * as flags from './flags';\n",
        "import Widget from './widget';\n",
        "import Execute from './execute';\n",
        "export const output = Invoke();\n",
        "export const color = Palette.Red;\n",
        "export const named = value;\n",
        "export const overload = choose('example');\n",
        "export const scope = flags;\n",
        "export const widget = Widget;\n",
        "export const executed = Execute();\n",
        "const localObject = { count: 1, probe() { return 2; } };\n",
        "export const valueBefore = localObject.count;\n",
        "localObject.count = 3;\n",
        "localObject.count++;\n",
        "export const method = localObject.probe;\n",
    );
    const FACTORY: &str = "function factory() { return function render() { return 1; }; }\nexport default factory();\n";
    const IMPLEMENTATION: &str =
        "function choose(value: string | number) { return String(value); }";
    const FLAGS: &str = concat!(
        "export enum Color { Red = 'red' }\n",
        "export const marker = 'test';\n",
        "export function choose(value: string): string;\n",
        "export function choose(value: number): string;\n",
        "export function choose(value: string | number) { return String(value); }\n",
    );
    let source = durable_test_tempdir();
    write_language_fixture(
        source.path(),
        &[
            ("client.ts", CLIENT),
            ("factory.ts", FACTORY),
            ("flags.ts", FLAGS),
            ("widget.ts", "export default class Widget { value = 1; }\n"),
            (
                "execute.ts",
                "export default function execute() { return 4; }\n",
            ),
            (
                "forward.ts",
                "import Value from './factory';\nexport default Value as () => number;\n",
            ),
        ],
    );
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(PartitionedRuntimeValuesProject),
        &deadline(),
    )
    .unwrap();
    let value_use = CLIENT.find("= value;").unwrap() + "= ".len();
    let observe = |service: &mut FirstSliceService, callable: &str| {
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let client = document
            .files
            .iter()
            .find(|file| file.path == "client.ts")
            .unwrap();
        for (text, start, role, predicate, target, kind) in [
            (
                "Invoke",
                CLIENT.find("Invoke()").unwrap(),
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "default",
                EntityKind::Export,
            ),
            (
                "Invoke",
                CLIENT.find("Invoke()").unwrap(),
                OccurrenceRole::Read,
                RelationPredicate::Reads,
                "Invoke",
                EntityKind::Import,
            ),
            (
                "Invoke",
                CLIENT.find("Invoke()").unwrap(),
                OccurrenceRole::CallSite,
                RelationPredicate::Calls,
                callable,
                EntityKind::Function,
            ),
            (
                "Palette",
                CLIENT.find("Palette.Red").unwrap(),
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "Color",
                EntityKind::Enum,
            ),
            (
                "Red",
                CLIENT.find("Red").unwrap(),
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "Red",
                EntityKind::Constant,
            ),
            (
                "value",
                value_use,
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "marker",
                EntityKind::Variable,
            ),
            (
                "value",
                value_use,
                OccurrenceRole::Read,
                RelationPredicate::Reads,
                "value",
                EntityKind::Import,
            ),
            (
                "choose",
                CLIENT.find("choose('example')").unwrap(),
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "choose",
                EntityKind::Function,
            ),
            (
                "flags",
                CLIENT.find("= flags").unwrap() + 2,
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "flags.ts",
                EntityKind::Module,
            ),
            (
                "Widget",
                CLIENT.rfind("Widget").unwrap(),
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "Widget",
                EntityKind::Class,
            ),
            (
                "Execute",
                CLIENT.find("Execute()").unwrap(),
                OccurrenceRole::CallSite,
                RelationPredicate::Calls,
                "execute",
                EntityKind::Function,
            ),
            (
                "count",
                CLIENT.find("localObject.count;").unwrap() + "localObject.".len(),
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "count",
                EntityKind::Field,
            ),
            (
                "count",
                CLIENT.find("localObject.count;").unwrap() + "localObject.".len(),
                OccurrenceRole::Read,
                RelationPredicate::Reads,
                "count",
                EntityKind::Field,
            ),
            (
                "count",
                CLIENT.find("localObject.count =").unwrap() + "localObject.".len(),
                OccurrenceRole::Write,
                RelationPredicate::Writes,
                "count",
                EntityKind::Field,
            ),
            (
                "count",
                CLIENT.find("localObject.count++").unwrap() + "localObject.".len(),
                OccurrenceRole::Read,
                RelationPredicate::Reads,
                "count",
                EntityKind::Field,
            ),
            (
                "count",
                CLIENT.find("localObject.count++").unwrap() + "localObject.".len(),
                OccurrenceRole::Write,
                RelationPredicate::Writes,
                "count",
                EntityKind::Field,
            ),
            (
                "probe",
                CLIENT.find("localObject.probe").unwrap() + "localObject.".len(),
                OccurrenceRole::Reference,
                RelationPredicate::RefersTo,
                "probe",
                EntityKind::Method,
            ),
            (
                "choose",
                CLIENT.find("choose('example')").unwrap(),
                OccurrenceRole::CallSite,
                RelationPredicate::Calls,
                "choose",
                EntityKind::Function,
            ),
            (
                "Red",
                CLIENT.find("Red").unwrap(),
                OccurrenceRole::Read,
                RelationPredicate::Reads,
                "Red",
                EntityKind::Constant,
            ),
        ] {
            let lo = u64::try_from(start).unwrap();
            let hi = lo + u64::try_from(text.len()).unwrap();
            let candidates = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.file == client.id
                        && site.role == role
                        && site.source.span().start_byte() == lo
                        && site.source.span().end_byte() == hi
                })
                .collect::<Vec<_>>();
            let [site] = candidates.as_slice() else {
                panic!("expected one {role:?} at {text}: {candidates:?}");
            };
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("unresolved {role:?} at {text}: {:?}", site.target);
            };
            let entity = document
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(
                (entity.kind, entity.canonical_name.as_str()),
                (kind, target)
            );
            if target == "choose" {
                let lo = u64::try_from(FLAGS.find(IMPLEMENTATION).unwrap()).unwrap();
                let source = entity.evidence.source.as_ref().unwrap().span();
                assert_eq!(source.start_byte(), lo);
                assert_eq!(
                    source.end_byte(),
                    lo + u64::try_from(IMPLEMENTATION.len()).unwrap()
                );
            }
            assert!(document.relations.iter().any(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == predicate
                    && edge.object == RelationEndpoint::Entity(symbol)
                    && edge.evidence.source == site.evidence.source
            }));
        }
        receipt.generation
    };
    let original = observe(&mut service, "render");
    let factory = source.path().join("factory.ts");
    fs::write(&factory, FACTORY.replace("render", "renderEdited")).unwrap();
    assert_ne!(observe(&mut service, "renderEdited"), original);
    fs::write(factory, FACTORY).unwrap();
    let restored = observe(&mut service, "render");
    assert_eq!(observe(&mut service, "render"), restored);
}

impl FirstSliceProjectAnalyzer for SourceBackedModuleNamesProject {
    fn provider_identity(&self) -> ContentHash {
        content_hash(b"source-backed-typescript-module-names-test")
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
        assert_eq!(request.language(), "typescript");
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
                    LanguageId::new("typescript").unwrap(),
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
            SemanticProjectLanguage::TypeScript,
            Arc::new(parser),
            ProducerIdentity::new("rootlight-project-semantics", "1.0.0", config).unwrap(),
            self.provider_identity(),
            context,
        )
        .unwrap();
        let sdk_request = rootlight_adapter_sdk::ProjectAnalysisRequest::new(
            AnalysisUnitId::new("fixture.module-names").unwrap(),
            BuildTargetId::new("//fixture:module-names").unwrap(),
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
        // The fixture admits the real multi-file SDK frontend in process;
        // native host isolation has its own independent acceptance coverage.
        Ok(FirstSliceProjectAnalysis::new(
            output.document().clone(),
            true,
        ))
    }
}

impl FirstSliceProjectAnalyzer for PartitionedImportProject {
    fn provider_identity(&self) -> ContentHash {
        super::typescript_computed_methods::source_project().provider_identity()
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        let analyzer = super::typescript_computed_methods::source_project();
        let mut documents = Vec::new();
        for inputs in request.inputs().chunks(1) {
            let output = analyzer.analyze(
                FirstSliceProjectAnalysisRequest { inputs, ..request },
                cancellation,
            )?;
            documents.extend(output.into_parts().0);
        }
        // Each partition uses the real source analyzer. This fixture supplies
        // admission rather than qualifying process isolation.
        Ok(FirstSliceProjectAnalysis::new_partitioned(documents, true))
    }
}

#[test]
fn typescript_runtime_values_keep_signature_calls_uncertain() {
    const CLIENT: &str = concat!(
        "import { inspect as show } from './signature';\n",
        "import { format as style } from './contract';\n",
        "import { process as handle, convert, wrapped, effect } from './implementation';\n",
        "export function run() { return [show(1), style(2), handle(3), convert(4), wrapped(5), effect(6)]; }\n",
    );
    let source = durable_test_tempdir();
    write_language_fixture(
        source.path(),
        &[
            ("client.ts", CLIENT),
            (
                "signature.ts",
                "export declare function inspect(value: number): number;\n",
            ),
            (
                "contract.d.ts",
                "export declare function format(value: number): number;\n",
            ),
            (
                "implementation.ts",
                concat!(
                    "export function process(value: number) { return value + 1; }\n",
                    "export const convert = (value: number) => value + 2;\n",
                    "function wrap() { return function inner(value: number) { return value + 3; }; }\n",
                    "export const wrapped = wrap();\n",
                    "function build() { return (value: number) => value + 4; }\n",
                    "export const effect = build();\n",
                ),
            ),
            (
                "unrelated.ts",
                "export function inspect(value: number) { return value * 2; }\n",
            ),
        ],
    );
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let client = document
        .files
        .iter()
        .find(|file| file.path == "client.ts")
        .unwrap();
    for (alias, provider, symbol, implementation) in [
        ("show", "signature.ts", "inspect", false),
        ("style", "contract.d.ts", "format", false),
        ("handle", "implementation.ts", "process", true),
        ("convert", "implementation.ts", "convert", true),
        ("wrapped", "implementation.ts", "wrapped", true),
        ("effect", "implementation.ts", "effect", true),
    ] {
        let provider = document
            .files
            .iter()
            .find(|file| file.path == provider)
            .unwrap();
        let definition = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == symbol
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == provider.id)
            })
            .unwrap();
        let start = u64::try_from(CLIENT.rfind(alias).unwrap()).unwrap();
        let end = start + u64::try_from(alias.len()).unwrap();
        let occurrence = |role| {
            let mut sites = document.occurrences.iter().filter(|site| {
                site.file == client.id
                    && site.role == role
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            });
            let site = sites.next().unwrap();
            assert!(sites.next().is_none());
            site
        };
        let exact = OccurrenceTarget::Resolved {
            symbol: definition.id,
        };
        assert_eq!(
            occurrence(OccurrenceRole::Reference).target,
            exact,
            "{alias}"
        );
        let read = occurrence(OccurrenceRole::Read);
        let OccurrenceTarget::Resolved { symbol } = read.target else {
            panic!("missing local import Read for {alias}");
        };
        assert!(document.entities.iter().any(|entity| {
            entity.id == symbol
                && entity.kind == EntityKind::Import
                && entity.canonical_name == alias
        }));
        let call = occurrence(OccurrenceRole::CallSite);
        let written_target = match alias {
            "convert" => Some(("(value: number) => value + 2", EntityKind::Closure)),
            "wrapped" => Some((
                "function inner(value: number) { return value + 3; }",
                EntityKind::Function,
            )),
            "effect" => Some(("(value: number) => value + 4", EntityKind::Closure)),
            _ => None,
        };
        let call_target = if let Some((written, kind)) = written_target {
            let source = fs::read_to_string(source.path().join("implementation.ts")).unwrap();
            let start = u64::try_from(source.find(written).unwrap()).unwrap();
            let end = start + u64::try_from(written.len()).unwrap();
            let span = SourceSpan::new(provider.id, start, end).unwrap();
            let callables = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == kind
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|evidence| evidence.span() == span)
                })
                .collect::<Vec<_>>();
            let [callable] = callables.as_slice() else {
                panic!("one exact written callable in the provider: {callables:?}");
            };
            callable.id
        } else {
            definition.id
        };
        let predicate = if implementation {
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved {
                    symbol: call_target
                },
                "{alias}"
            );
            RelationPredicate::Calls
        } else {
            assert_eq!(
                call.target,
                OccurrenceTarget::Candidates {
                    symbols: vec![definition.id],
                    total_count: 1,
                    completeness: CoverageStatus::Complete,
                },
                "{alias}"
            );
            assert!(!document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(definition.id)
                    && edge.evidence.source == call.evidence.source
            }));
            RelationPredicate::DispatchCandidate
        };
        let edges = document
            .relations
            .iter()
            .filter(|edge| edge.subject == RelationEndpoint::Occurrence(call.id))
            .collect::<Vec<_>>();
        let [edge] = edges.as_slice() else {
            panic!("expected one call relation for {alias}");
        };
        assert_eq!(edge.predicate, predicate, "{alias}");
        assert_eq!(edge.object, RelationEndpoint::Entity(call_target));
        assert_eq!(edge.evidence.source, call.evidence.source);
    }
}

#[test]
fn typescript_bare_values_need_module_or_ambient_visibility() {
    const CLIENT: &str = concat!(
        "import { reachable } from './provider';\n",
        "function local() { return 1; }\n",
        "export function useValues(values: number[]) {\n",
        "  return values.map(() => { selected(); reachable(); return local(); });\n",
        "}\n",
    );
    let source = durable_test_tempdir();
    write_language_fixture(
        source.path(),
        &[
            ("client.ts", CLIENT),
            (
                "provider.ts",
                "export declare function selected(): number;\n\
                 export function reachable() { return 2; }\n",
            ),
        ],
    );
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let client = document
        .files
        .iter()
        .find(|f| f.path == "client.ts")
        .unwrap()
        .id;
    let provider = document
        .files
        .iter()
        .find(|f| f.path == "provider.ts")
        .unwrap()
        .id;
    assert!(document.entities.iter().any(|entity| {
        entity.canonical_name == "selected"
            && entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == provider)
    }));
    for (name, expected_home) in [
        ("selected", None),
        ("reachable", Some(provider)),
        ("local", Some(client)),
    ] {
        let start = CLIENT.rfind(&format!("{name}()")).unwrap();
        let end = start + name.len();
        for role in [OccurrenceRole::CallSite, OccurrenceRole::Reference] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.file == client
                        && site.role == role
                        && site.source.span().start_byte() == start as u64
                        && site.source.span().end_byte() == end as u64
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("{name} {role:?} {sites:?}");
            };
            if let Some(home) = expected_home {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("Expected an exact accessible lexical name: {site:?}");
                };
                assert!(document.entities.iter().any(|entity| {
                    entity.id == symbol
                        && entity.canonical_name == name
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == home)
                }));
            } else {
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                    "{site:?}"
                );
                assert!(!document.relations.iter().any(|edge| {
                    edge.evidence.source.as_ref() == Some(&site.source)
                        && matches!(
                            edge.predicate,
                            RelationPredicate::Calls
                                | RelationPredicate::DispatchCandidate
                                | RelationPredicate::RefersTo
                        )
                }));
            }
        }
    }
}

fn assert_deep_import_authority(document: &NormalizedIrDocument) {
    let file = document
        .files
        .iter()
        .find(|file| file.path == "src/core/client.ts")
        .unwrap();
    let project = document
        .provenance
        .iter()
        .find(|row| row.id == file.provenance)
        .unwrap();
    assert_eq!(
        project.producer_kind,
        rootlight_ir::ProducerKind::Derivation
    );
    assert_eq!(project.tier, AnalysisTier::TierB);
    let module = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Module
                && entity.container == Some(ContainerRef::File(file.id))
        })
        .collect::<Vec<_>>();
    assert_eq!(module.len(), 1);
    for envelope in document
        .extensions
        .iter()
        .filter(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
    {
        let producer = document
            .provenance
            .iter()
            .find(|row| row.id == envelope.provenance)
            .unwrap();
        assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Parser);
        assert_eq!(producer.tier, AnalysisTier::TierD);
        assert_ne!(producer.id, file.provenance);
        let source = envelope.evidence.source.as_ref().unwrap();
        assert_eq!(source.content_hash(), file.content_hash);
        let sites = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::ImportUse && site.source == *source)
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].enclosing, Some(module[0].id));
    }
}

fn import_composition_fixture() -> (NormalizedIrDocument, NormalizedIrDocument) {
    let (native, _) = structural_refinement_fixture("ts", "import value from './missing';\n");
    let file = &native.files[0];
    let original = native
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .unwrap();
    let envelope = native
        .extensions
        .iter()
        .find(|envelope| {
            envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && envelope.evidence.derivation == [rootlight_ir::FactRef::Entity(original.id)]
        })
        .unwrap();
    let mut claim = rootlight_ir::decode_symbol_identity_claim_envelope(envelope).unwrap();
    let mut producer = native
        .provenance
        .iter()
        .find(|row| row.id == file.provenance)
        .unwrap()
        .clone();
    producer.producer_kind = rootlight_ir::ProducerKind::Derivation;
    producer.tier = AnalysisTier::TierB;
    producer.rule = Some("rootlight.project-structural.v1".into());
    producer.build_context =
        BuildContextIdentity::new(content_hash(b"current project import context"));
    producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
    claim.build_context_discriminator = producer.build_context.digest().as_bytes().to_vec();
    claim.symbol = claim.derived_symbol();
    let mut current_file = file.clone();
    current_file.provenance = producer.id;
    let mut module = original.clone();
    module.id = claim.symbol;
    module.provenance = producer.id;
    module.tier = AnalysisTier::TierB;
    let full = file.evidence.source.clone().unwrap();
    let mut project = NormalizedIrDocument::empty(native.repository, native.generation);
    project.version = native.version;
    project.files.push(current_file);
    project.entities.push(module);
    project.provenance.push(producer.clone());
    project.extensions.push(
        rootlight_ir::new_symbol_identity_claim_envelope(
            &claim,
            native.generation,
            producer.id,
            full,
        )
        .unwrap(),
    );
    assert_ne!(project.entities[0].id, original.id);
    (native, project)
}

#[test]
fn native_import_composition_keeps_canonical_envelope_and_maps_only_the_owner() {
    let (native, project) = import_composition_fixture();
    let refined = crate::refinement::retain_structural_occurrences(
        project.clone(),
        std::slice::from_ref(&native),
        &rootlight_ir::IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    let envelope = native
        .extensions
        .iter()
        .find(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .unwrap();
    assert_eq!(
        refined.extensions.iter().find(|row| row.id == envelope.id),
        Some(envelope)
    );
    let site = refined
        .occurrences
        .iter()
        .find(|row| row.syntax_kind == "typescript.native_import.import")
        .unwrap();
    assert_eq!(site.enclosing, Some(project.entities[0].id));
    assert_eq!(site.source, *envelope.evidence.source.as_ref().unwrap());
    assert_eq!(site.provenance, envelope.provenance);
    assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    assert_eq!(
        site.id,
        rootlight_ir::derive_occurrence_record_id(site).unwrap()
    );
    assert!(
        !refined
            .relations
            .iter()
            .any(|row| row.predicate == RelationPredicate::Imports)
    );
    assert!(
        refined
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "unresolved-import-target"
                && gap.source == site.source
                && gap.provenance == envelope.provenance)
    );
}

#[test]
fn native_import_composition_refuses_mutated_authority_and_conflicting_sites() {
    let (native, project) = import_composition_fixture();
    for mutation in 0..8 {
        let mut native = native.clone();
        let mut project = project.clone();
        let index = native
            .extensions
            .iter()
            .position(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
            .unwrap();
        match mutation {
            0 => native.extensions[index].payload.push(' '),
            1 => native.provenance[0].input_sources.clear(),
            2 => native.files[0].content_hash = content_hash(b"stale native bytes"),
            3 => native.extensions.push(native.extensions[index].clone()),
            4 => project.extensions.push(project.extensions[0].clone()),
            5 => {
                project.entities[0].evidence.source = Some(SourceRef::new(
                    project.repository,
                    project.generation,
                    project.entities[0].evidence.source.as_ref().unwrap().span(),
                    content_hash(b"stale project bytes"),
                    None,
                ))
            }
            6 => {
                let mut site = native
                    .occurrences
                    .iter()
                    .find(|row| row.syntax_kind == "typescript.native_import.import")
                    .unwrap()
                    .clone();
                site.target = OccurrenceTarget::Resolved {
                    symbol: project.entities[0].id,
                };
                site.id = rootlight_ir::derive_occurrence_record_id(&site).unwrap();
                project.occurrences.push(site);
            }
            7 => {
                let module = native
                    .entities
                    .iter()
                    .find(|row| row.kind == EntityKind::Module)
                    .unwrap()
                    .id;
                let site = native
                    .occurrences
                    .iter_mut()
                    .find(|row| row.syntax_kind == "typescript.native_import.import")
                    .unwrap();
                site.target = OccurrenceTarget::Resolved { symbol: module };
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            crate::refinement::retain_structural_occurrences(
                project,
                &[native],
                &rootlight_ir::IrLimits::default(),
                &deadline()
            )
            .is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn native_import_composition_rejects_otherwise_matching_forged_producer_ids() {
    let (native, project) = import_composition_fixture();
    for forge_native in [true, false] {
        let mut native = native.clone();
        let mut project = project.clone();
        let document = if forge_native {
            &mut native
        } else {
            &mut project
        };
        let old = document.files[0].provenance;
        let forged = FactId::from_bytes([242; 20]);
        let producer = document
            .provenance
            .iter_mut()
            .find(|row| row.id == old)
            .unwrap();
        producer.id = forged;
        assert_ne!(
            rootlight_ir::derive_provenance_record_id(producer).unwrap(),
            forged
        );
        document.files[0].provenance = forged;
        for entity in &mut document.entities {
            if entity.provenance == old {
                entity.provenance = forged;
            }
        }
        for envelope in &mut document.extensions {
            if envelope.provenance != old {
                continue;
            }
            let source = envelope.evidence.source.clone().unwrap();
            if envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE {
                let claim = rootlight_ir::decode_symbol_identity_claim_envelope(envelope).unwrap();
                *envelope = rootlight_ir::new_symbol_identity_claim_envelope(
                    &claim,
                    document.generation,
                    forged,
                    source,
                )
                .unwrap();
            } else if envelope.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE {
                let import =
                    rootlight_ir::decode_typescript_module_import_envelope(envelope).unwrap();
                *envelope = rootlight_ir::new_typescript_module_import_envelope(
                    document.repository,
                    document.generation,
                    forged,
                    source,
                    &import,
                )
                .unwrap();
            }
        }
        for site in &mut document.occurrences {
            if site.provenance == old {
                site.provenance = forged;
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            }
        }
        for gap in &mut document.skipped_regions {
            if gap.provenance == old {
                gap.provenance = forged;
                gap.id = rootlight_ir::derive_skipped_region_id(gap).unwrap();
            }
        }
        let before = project.clone();
        assert_eq!(
            crate::refinement::retain_typescript_imports_for_test(
                &mut project,
                &[native],
                &rootlight_ir::IrLimits::default(),
                &deadline()
            ),
            Err(FirstSliceError::Identity)
        );
        assert_eq!(project, before);
    }
}

#[test]
fn native_import_composition_rejects_encoded_envelope_quota_atomically() {
    let (native, mut project) = import_composition_fixture();
    let envelope = native
        .extensions
        .iter()
        .find(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .unwrap();
    let encoded = serde_json::to_vec(envelope).unwrap().len();
    assert!(encoded > envelope.payload.len());
    let mut limits = rootlight_ir::IrLimits::default();
    limits.max_extension_envelope_bytes = encoded - 1;
    let before = project.clone();
    assert!(matches!(
        crate::refinement::retain_typescript_imports_for_test(
            &mut project,
            std::slice::from_ref(&native),
            &limits,
            &deadline()
        ),
        Err(FirstSliceError::ResourceLimit {
            resource: FirstSliceResource::ExtensionBytes,
            ..
        })
    ));
    assert_eq!(project, before);
    limits.max_extension_envelope_bytes = encoded;
    crate::refinement::retain_typescript_imports_for_test(
        &mut project,
        std::slice::from_ref(&native),
        &limits,
        &deadline(),
    )
    .unwrap();
    assert!(project.extensions.contains(envelope));
}

#[test]
fn native_import_composition_obeys_extension_limits_and_cancellation() {
    let (native, project) = import_composition_fixture();
    for resource in 0..3 {
        let mut limits = rootlight_ir::IrLimits::default();
        match resource {
            0 => limits.max_extensions = project.extensions.len(),
            1 => {
                limits.max_total_extension_bytes =
                    project.extensions.iter().map(|row| row.payload.len()).sum()
            }
            2 => limits.max_occurrences = 0,
            _ => unreachable!(),
        }
        assert!(matches!(
            crate::refinement::retain_structural_occurrences(
                project.clone(),
                std::slice::from_ref(&native),
                &limits,
                &deadline()
            ),
            Err(FirstSliceError::ResourceLimit { .. })
        ));
    }
    let cancelled = Cancellation::new();
    cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(matches!(
        crate::refinement::retain_structural_occurrences(
            project,
            std::slice::from_ref(&native),
            &rootlight_ir::IrLimits::default(),
            &cancelled
        ),
        Err(FirstSliceError::Cancelled(_))
    ));
}

#[test]
fn literal_dynamic_import_survives_project_partitions_and_target_edits() {
    const SOURCE: &str = concat!(
        "export const selected = () => import('./selected');\n",
        "export const external = () => import('external');\n",
        "export const outside = () => import('../escaped');\n",
    );
    let fixture = durable_test_tempdir();
    write_language_fixture(
        fixture.path(),
        &[
            ("client.ts", SOURCE),
            ("external.ts", "export const value = 2;\n"),
            ("escaped.ts", "export const value = 3;\n"),
        ],
    );
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::new(PartitionedImportProject),
            &deadline(),
        )
        .unwrap()
    };
    let mut service = open();
    let verify = |service: &FirstSliceService, generation, expected: bool| {
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let file = document
            .files
            .iter()
            .find(|row| row.path == "client.ts")
            .unwrap();
        for (literal, bound) in [
            ("'./selected'", expected),
            ("'external'", false),
            ("'../escaped'", false),
        ] {
            let start = u64::try_from(SOURCE.find(literal).unwrap()).unwrap();
            let end = start + u64::try_from(literal.len()).unwrap();
            let span = SourceSpan::new(file.id, start, end).unwrap();
            let observations = document
                .occurrences
                .iter()
                .filter(|row| row.role == OccurrenceRole::ImportUse && row.source.span() == span)
                .collect::<Vec<_>>();
            let [site] = observations.as_slice() else {
                panic!("expected one authored module operand: {observations:?}");
            };
            let imports = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Imports
                        && edge.evidence.source.as_ref() == Some(&site.source)
                })
                .collect::<Vec<_>>();
            if bound {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!(
                        "expected a resolved target for {literal}, got {:?}",
                        site.target
                    );
                };
                assert!(document.entities.iter().any(|entity| entity.id == symbol
                    && entity.kind == EntityKind::Module
                    && entity.canonical_name == "selected.ts"));
                let [edge] = imports.as_slice() else {
                    panic!("expected one file-owned module edge: {imports:?}");
                };
                assert_eq!(edge.subject, RelationEndpoint::File(file.id));
                assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
                assert!(
                    !document
                        .skipped_regions
                        .iter()
                        .any(|gap| gap.source == site.source
                            && gap.detail == "ecmascript-dynamic-import-target-unavailable")
                );
            } else {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
                assert!(imports.is_empty());
            }
        }
    };
    let mut restored = None;
    for (present, competing, expected) in [
        (true, false, true),
        (true, true, false),
        (false, false, false),
        (true, false, true),
    ] {
        for (path, exists) in [("selected.ts", present), ("selected.tsx", competing)] {
            let path = fixture.path().join(path);
            if exists {
                fs::write(path, "export const value = 1;\n").unwrap();
            } else if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }
        let receipt = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        verify(&service, receipt.generation, expected);
        restored = Some(receipt.generation);
    }
    let restored = restored.unwrap();
    let unchanged = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(unchanged.generation, restored);
    drop(service);
    verify(&open(), restored, true);
}

#[test]
fn native_import_authority_survives_deep_partition_pressure_and_reopen() {
    let fixture = durable_test_tempdir();
    fs::create_dir_all(fixture.path().join("src/core")).unwrap();
    fs::create_dir_all(fixture.path().join("src/v3")).unwrap();
    let text = format!("{}{IMPORTS}", "noise();\n".repeat(320));
    fs::write(fixture.path().join("src/core/client.ts"), &text).unwrap();
    fs::write(
        fixture.path().join("src/core/events.ts"),
        "export function value() { return 1; }\n",
    )
    .unwrap();
    fs::write(
        fixture.path().join("src/v3/currentInstance.ts"),
        "export const alias = 1;\n",
    )
    .unwrap();
    fs::write(
        fixture.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/v3/*"]}}}"#,
    )
    .unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let open = || {
        FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::new(PartitionedImportProject),
            &deadline(),
        )
        .unwrap()
    };
    let mut service = open();
    let mut last = None;
    for (competitor, target, expected) in [
        (false, true, Some("src/core/events.ts")),
        (true, true, None),
        (false, true, Some("src/core/events.ts")),
        (false, false, None),
        (false, true, Some("src/core/events.ts")),
    ] {
        for (path, present) in [
            ("src/core/events.ts", target),
            ("src/core/events.tsx", competitor),
        ] {
            let path = fixture.path().join(path);
            if present {
                fs::write(path, "export function value() { return 1; }\n").unwrap();
            } else if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }
        let receipt = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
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
        assert_bindings(snapshot.document(), expected);
        assert_deep_import_authority(snapshot.document());
        assert!(
            !snapshot
                .document()
                .diagnostics
                .iter()
                .any(|row| row.code == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC)
        );
        let client = snapshot
            .document()
            .files
            .iter()
            .find(|file| file.path == "src/core/client.ts")
            .unwrap();
        assert_eq!(
            snapshot
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.file == client.id
                        && site.role == OccurrenceRole::CallSite
                        && site.source.content_hash() == content_hash(text.as_bytes())
                })
                .count(),
            321,
            "all 320 pressure calls and the imported call survive"
        );
        let reads = snapshot
            .document()
            .extensions
            .iter()
            .filter(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
            .map(|row| row.evidence.source.clone().unwrap())
            .collect::<Vec<_>>();
        drop(snapshot);
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                reads,
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 3);
        for chunk in &read.data.chunks {
            let span = chunk.reference.span();
            assert_eq!(
                chunk.bytes,
                text.as_bytes()[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()]
            );
        }
        assert_eq!(
            service
                .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
                .unwrap()
                .generation,
            receipt.generation
        );
        last = Some(receipt.generation);
    }
    drop(service);
    let mut reopened = open();
    let generation = last.unwrap();
    let snapshot = reopened.loaded_generation_snapshot(generation).unwrap();
    assert_bindings(snapshot.document(), Some("src/core/events.ts"));
    assert_deep_import_authority(snapshot.document());
    drop(snapshot);
    assert_eq!(
        reopened
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap()
            .generation,
        generation
    );
}

fn assert_bindings(document: &NormalizedIrDocument, expected: Option<&str>) {
    let mut claims = 0;
    for envelope in document
        .extensions
        .iter()
        .filter(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
    {
        let claim = rootlight_ir::decode_typescript_module_import_envelope(envelope).unwrap();
        let source = envelope.evidence.source.as_ref().unwrap();
        let site = document
            .occurrences
            .iter()
            .find(|row| {
                row.syntax_kind == "typescript.native_import.import" && row.source == *source
            })
            .unwrap();
        claims += 1;
        if claim.module == "./events" {
            match (expected, &site.target) {
                (Some(path), OccurrenceTarget::Resolved { symbol }) => {
                    let target = document
                        .entities
                        .iter()
                        .find(|row| row.id == *symbol)
                        .unwrap();
                    assert_eq!(target.kind, EntityKind::Module);
                    let file = document
                        .files
                        .iter()
                        .find(|row| {
                            target.container == Some(rootlight_ir::ContainerRef::File(row.id))
                        })
                        .unwrap();
                    assert_eq!(file.path, path);
                    let edges = document
                        .relations
                        .iter()
                        .filter(|row| {
                            row.predicate == RelationPredicate::Imports
                                && row.subject == RelationEndpoint::Occurrence(site.id)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(edges.len(), 1);
                    assert_eq!(edges[0].object, RelationEndpoint::Entity(*symbol));
                }
                (None, OccurrenceTarget::Unresolved { .. }) => {}
                _ => panic!("relative module target differs from retained inventory"),
            }
        } else if claim.module == "v3/currentInstance" {
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("the fixture's source-owned paths mapping is unavailable");
            };
            let target = document
                .entities
                .iter()
                .find(|row| row.id == symbol)
                .unwrap();
            assert_eq!(target.kind, EntityKind::Module);
            let file = document
                .files
                .iter()
                .find(|row| target.container == Some(rootlight_ir::ContainerRef::File(row.id)))
                .unwrap();
            assert_eq!(file.path, "src/v3/currentInstance.ts");
            let config = document
                .files
                .iter()
                .find(|row| row.path == "tsconfig.json")
                .unwrap();
            let proof = document
                .provenance
                .iter()
                .find(|row| row.id == site.provenance)
                .unwrap();
            assert!(
                proof
                    .evidence_sources
                    .contains(config.evidence.source.as_ref().unwrap())
            );
        } else {
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                "{}",
                claim.module
            );
        }
    }
    assert_eq!(claims, 3);
    assert!(
        document
            .relations
            .iter()
            .all(|row| row.predicate != RelationPredicate::Calls),
        "a module match alone cannot bind the imported function call"
    );
}

#[test]
fn typescript_relative_modules_follow_target_inventory_and_durable_reopen() {
    let fixture = TempDir::new().unwrap();
    let state = durable_test_tempdir();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    fs::create_dir_all(fixture.path().join("src/core/events")).unwrap();
    fs::create_dir_all(fixture.path().join("src/v3")).unwrap();
    fs::create_dir_all(fixture.path().join("other")).unwrap();
    fs::write(fixture.path().join("src/core/lifecycle.ts"), IMPORTS).unwrap();
    fs::write(
        fixture.path().join("other/events.ts"),
        "export function value() { return 9; }\n",
    )
    .unwrap();
    fs::write(
        fixture.path().join("src/v3/currentInstance.ts"),
        "export const alias = 1;\n",
    )
    .unwrap();
    fs::write(
        fixture.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/v3/*"]}}}"#,
    )
    .unwrap();
    let mut service = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    let mut prior = None;
    for (changed, source, expected) in [
        (
            "src/core/events.ts",
            Some("export function value() { return 1; }\n"),
            Some("src/core/events.ts"),
        ),
        (
            "src/core/events.tsx",
            Some("export function value() { return 2; }\n"),
            None,
        ),
        ("src/core/events.tsx", None, Some("src/core/events.ts")),
        ("src/core/events.ts", None, None),
        (
            "src/core/events/index.ts",
            Some("export function value() { return 3; }\n"),
            Some("src/core/events/index.ts"),
        ),
        (
            "src/core/events.d.ts",
            Some("export declare function value(): number;\n"),
            None,
        ),
        (
            "src/core/events.d.ts",
            None,
            Some("src/core/events/index.ts"),
        ),
    ] {
        let path = fixture.path().join(changed);
        if let Some(source) = source {
            fs::write(path, source).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        if let Some(prior) = prior {
            assert_ne!(receipt.generation, prior);
            assert!(
                service
                    .incremental_evidence(receipt.generation)
                    .unwrap()
                    .reused_parser_artifacts()
                    >= 1
            );
        }
        prior = Some(receipt.generation);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_bindings(snapshot.document(), expected);
        drop(snapshot);
        assert_eq!(
            service
                .index_repository(fixture.path(), &deadline())
                .unwrap()
                .generation,
            receipt.generation
        );
        let prepared = service
            .prepare_repository_with_options(
                fixture.path(),
                FirstSliceIndexOptions::clean_rebuild(FirstSliceIndexMode::Structural),
                &deadline(),
            )
            .unwrap();
        let clean = service
            .publish_prepared_with_metrics(prepared, &deadline())
            .unwrap();
        assert!(receipt.logical_snapshot.is_some());
        assert_eq!(clean.receipt().logical_snapshot, receipt.logical_snapshot);
    }
    let generation = service
        .index_repository(fixture.path(), &deadline())
        .unwrap()
        .generation;
    drop(service);
    let mut reopened = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    let snapshot = reopened.loaded_generation_snapshot(generation).unwrap();
    assert_bindings(snapshot.document(), Some("src/core/events/index.ts"));
    drop(snapshot);
    assert_eq!(
        reopened
            .index_repository(fixture.path(), &deadline())
            .unwrap()
            .generation,
        generation
    );
}

#[test]
fn typescript_module_literals_preserve_utf16_physical_ranges_and_raw_hashes() {
    let prefix = "// λ🙂\n";
    let statement = "import { value } from './events';";
    let source = format!("{prefix}{statement}\n");
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(source.encode_utf16().flat_map(u16::to_le_bytes));
    let fixture = TempDir::new().unwrap();
    fs::write(fixture.path().join("client.ts"), &bytes).unwrap();
    fs::write(
        fixture.path().join("events.ts"),
        "export const value = 1;\n",
    )
    .unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let envelope = document
        .extensions
        .iter()
        .find(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .unwrap();
    let import = rootlight_ir::decode_typescript_module_import_envelope(envelope).unwrap();
    assert_eq!(import.module, "./events");
    let literal_offset = source.find("'./events'").unwrap();
    let expected_start = 2 + source[..literal_offset].encode_utf16().count() * 2;
    assert_eq!(
        import.literal.start_byte(),
        u64::try_from(expected_start).unwrap()
    );
    assert_eq!(
        import.literal.end_byte(),
        u64::try_from(expected_start + "'./events'".encode_utf16().count() * 2).unwrap()
    );
    let import_source = envelope.evidence.source.as_ref().unwrap();
    assert_eq!(import_source.content_hash(), content_hash(&bytes));
    let site = document
        .occurrences
        .iter()
        .find(|row| row.source == *import_source && row.role == OccurrenceRole::ImportUse)
        .unwrap();
    assert_eq!(site.syntactic_text_hash, content_hash(statement.as_bytes()));
    assert!(matches!(site.target, OccurrenceTarget::Resolved { .. }));
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![import_source.clone()],
            SourceReadOptions::new()
                .with_encoding(SourceEncoding::Bytes)
                .with_context_lines_before(0)
                .with_context_lines_after(0),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        read.data.chunks[0].bytes,
        statement
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    );
}

fn configured_target(document: &NormalizedIrDocument, module: &str) -> Option<String> {
    let mut matches = document.extensions.iter().filter_map(|envelope| {
        if envelope.namespace != TYPESCRIPT_MODULE_IMPORT_NAMESPACE {
            return None;
        }
        let claim = rootlight_ir::decode_typescript_module_import_envelope(envelope).unwrap();
        if claim.module != module {
            return None;
        }
        let source = envelope.evidence.source.as_ref().unwrap();
        let site = document
            .occurrences
            .iter()
            .find(|row| {
                row.source == *source && row.syntax_kind == "typescript.native_import.import"
            })
            .unwrap();
        match site.target {
            OccurrenceTarget::Resolved { symbol } => {
                let target = document
                    .entities
                    .iter()
                    .find(|row| row.id == symbol)
                    .unwrap();
                assert_eq!(target.kind, EntityKind::Module);
                let file = document
                    .files
                    .iter()
                    .find(|row| target.container == Some(rootlight_ir::ContainerRef::File(row.id)))
                    .unwrap();
                assert_eq!(target.evidence.source, file.evidence.source);
                assert_eq!(
                    file.evidence.source.as_ref().unwrap().span().end_byte(),
                    file.byte_length
                );
                let config = document
                    .files
                    .iter()
                    .find(|row| row.path == "tsconfig.json")
                    .unwrap();
                let proof = document
                    .provenance
                    .iter()
                    .find(|row| row.id == site.provenance)
                    .unwrap();
                assert_eq!(
                    proof.rule.as_deref(),
                    Some("typescript-configured-module-import-v1.indexed_snapshot")
                );
                assert!(
                    proof
                        .evidence_sources
                        .contains(config.evidence.source.as_ref().unwrap())
                );
                let edges = document
                    .relations
                    .iter()
                    .filter(|row| {
                        row.predicate == RelationPredicate::Imports
                            && row.subject == RelationEndpoint::Occurrence(site.id)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].object, RelationEndpoint::Entity(symbol));
                Some(Some(file.path.clone()))
            }
            OccurrenceTarget::Unresolved { .. } => {
                assert!(
                    document
                        .relations
                        .iter()
                        .all(|row| row.predicate != RelationPredicate::Imports
                            || row.subject != RelationEndpoint::Occurrence(site.id))
                );
                Some(None)
            }
            OccurrenceTarget::Candidates { .. } => {
                panic!("configured import cannot donate spelling candidates")
            }
        }
    });
    let target = matches.next().expect("native import claim is retained");
    assert!(matches.next().is_none());
    target
}

#[test]
fn vue_original_shared_import_uses_physical_tsconfig_and_module_sources() {
    let fixture = TempDir::new().unwrap();
    for (path, bytes) in [
        (
            "tsconfig.json",
            include_bytes!("../../tests/fixtures/vue_aliases/tsconfig.json").as_slice(),
        ),
        (
            "src/core/util/next-tick.ts",
            include_bytes!("../../tests/fixtures/vue_aliases/src/core/util/next-tick.ts")
                .as_slice(),
        ),
        (
            "src/shared/util.ts",
            include_bytes!("../../tests/fixtures/vue_aliases/src/shared/util.ts").as_slice(),
        ),
    ] {
        let target = fixture.path().join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, bytes).unwrap();
    }
    let mut service = FirstSliceService::new(3).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    assert_eq!(
        configured_target(document, "shared/util"),
        Some("src/shared/util.ts".to_owned())
    );
    let next_tick = document
        .files
        .iter()
        .find(|row| row.path == "src/core/util/next-tick.ts")
        .unwrap();
    assert_eq!(
        next_tick.content_hash,
        content_hash(include_bytes!(
            "../../tests/fixtures/vue_aliases/src/core/util/next-tick.ts"
        ))
    );
    let claim = document
        .extensions
        .iter()
        .find(|row| {
            row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE
                && rootlight_ir::decode_typescript_module_import_envelope(row)
                    .unwrap()
                    .module
                    == "shared/util"
        })
        .unwrap();
    let literal = rootlight_ir::decode_typescript_module_import_envelope(claim)
        .unwrap()
        .literal;
    assert_eq!((literal.start_byte(), literal.end_byte()), (55, 68));
    let target_functions = document
        .entities
        .iter()
        .filter(|row| {
            row.kind == EntityKind::Function
                && row
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() != next_tick.id)
        })
        .map(|row| row.id)
        .collect::<BTreeSet<_>>();
    assert!(document.relations.iter().filter(|row| row.predicate == RelationPredicate::Calls && row.evidence.source.as_ref().is_some_and(|source| source.span().file() == next_tick.id)).all(|row| !matches!(row.object, RelationEndpoint::Entity(id) if target_functions.contains(&id))));
}

#[test]
fn configured_module_config_only_edits_noop_restore_and_reopen_preserve_symbol_ids() {
    const FIRST: &str = r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/first/*"]}}}"#;
    const OTHER: &str = r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/other/*"]}}}"#;
    assert_eq!(FIRST.len(), OTHER.len());
    let fixture = TempDir::new().unwrap();
    let state = durable_test_tempdir();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    write_language_fixture(
        fixture.path(),
        &[
            (
                "src/main.ts",
                "import type { Item } from 'v3/item';\nexport const written = 1;\n",
            ),
            (
                "src/first/item.ts",
                "export type Item = { first: number };\n",
            ),
            (
                "src/other/item.ts",
                "export type Item = { other: number };\n",
            ),
            ("tsconfig.json", FIRST),
        ],
    );
    let mut service = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    let mut previous = None;
    let mut ids = None;
    for (config, expected) in [
        (Some(FIRST), Some("src/first/item.ts")),
        (Some(OTHER), Some("src/other/item.ts")),
        (Some("{"), None),
        (None, None),
        (Some(FIRST), Some("src/first/item.ts")),
    ] {
        if let Some(config) = config {
            fs::write(fixture.path().join("tsconfig.json"), config).unwrap();
        } else {
            fs::remove_file(fixture.path().join("tsconfig.json")).unwrap();
        }
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        if let Some(previous) = previous {
            assert_ne!(receipt.generation, previous);
        }
        previous = Some(receipt.generation);
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_eq!(
            configured_target(snapshot.document(), "v3/item"),
            expected.map(str::to_owned)
        );
        let current = snapshot
            .document()
            .entities
            .iter()
            .filter(|row| row.language == "typescript")
            .map(|row| row.id)
            .collect::<BTreeSet<_>>();
        if let Some(ids) = &ids {
            assert_eq!(&current, ids);
        } else {
            ids = Some(current);
        }
        drop(snapshot);
        assert_eq!(
            service
                .index_repository(fixture.path(), &deadline())
                .unwrap()
                .generation,
            receipt.generation
        );
        let rebuilt = service
            .prepare_repository_with_options(
                fixture.path(),
                FirstSliceIndexOptions::clean_rebuild(FirstSliceIndexMode::Structural),
                &deadline(),
            )
            .unwrap();
        let rebuilt = service
            .publish_prepared_with_metrics(rebuilt, &deadline())
            .unwrap();
        assert_eq!(rebuilt.receipt().logical_snapshot, receipt.logical_snapshot);
    }
    let last = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    drop(service);
    let mut reopened = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    let snapshot = reopened
        .loaded_generation_snapshot(last.generation)
        .unwrap();
    assert_eq!(
        configured_target(snapshot.document(), "v3/item"),
        Some("src/first/item.ts".to_owned())
    );
    drop(snapshot);
    assert_eq!(
        reopened
            .index_repository(fixture.path(), &deadline())
            .unwrap()
            .generation,
        last.generation
    );
}

#[test]
fn configured_context_host_workspace_exact_short_and_first_failure_are_preserved() {
    let fixture = TempDir::new().unwrap();
    let config = r#"{"compilerOptions":{"paths":{"v3/*":["src/*"]}}}"#;
    write_language_fixture(
        fixture.path(),
        &[
            ("tsconfig.json", config),
            ("client.ts", "import { value } from 'v3/value';\n"),
            ("src/value.ts", "export const value = 1;\n"),
        ],
    );
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let root = RepositoryRoot::open(document.repository, fixture.path()).unwrap();
    let source = RustSourceInput {
        snapshot: root
            .snapshot(
                &RelativePath::parse(Path::new("tsconfig.json")).unwrap(),
                1024,
            )
            .unwrap(),
        encoding: "utf-8".to_owned(),
        generated: false,
        origins: Vec::new(),
    };
    let expected = rootlight_resolve::TypeScriptConfigInput::workspace_bytes(
        &[rootlight_resolve::TypeScriptConfigInput::new(
            source.snapshot.file(),
            source.snapshot.content(),
        )],
        document,
    )
    .unwrap();
    for limit in [expected, expected - 1] {
        let mut admitted = 0_u64;
        let result = prepare_typescript_config_inputs(
            document,
            std::slice::from_ref(&source),
            &deadline(),
            &mut |bytes| {
                let next = admitted.checked_add(bytes).unwrap();
                if next > limit {
                    return Err(FirstSliceError::Limits);
                }
                admitted = next;
                Ok(())
            },
        );
        if limit == expected {
            assert_eq!(result.unwrap().len(), 1);
            assert_eq!(admitted, expected);
        } else {
            assert!(matches!(result, Err(FirstSliceError::Limits)));
            assert!(admitted < expected);
        }
    }
    for available in [expected, expected - 1] {
        let host = FirstSliceService::new(2).unwrap();
        let generation = GenerationId::from_bytes([0x79; 20]);
        let floor = MAX_FIRST_SLICE_GENERATION_MEMORY_BYTES
            .checked_sub(available)
            .unwrap();
        let mut reservation = host
            .reserve_generation_memory(generation, floor, PendingGenerationMemory::Reserved)
            .unwrap();
        let mut admission = generation_admission::GenerationAdmission::new(floor).unwrap();
        let result = prepare_typescript_config_inputs(
            document,
            std::slice::from_ref(&source),
            &deadline(),
            &mut |bytes| {
                admission.admit_final_workspace(bytes, &mut reservation, false, &deadline())
            },
        );
        if available == expected {
            assert_eq!(result.unwrap().len(), 1);
        } else {
            assert!(matches!(
                result,
                Err(FirstSliceError::GenerationMemoryLimit { .. })
            ));
        }
        drop(reservation);
        assert!(
            !host
                .generation_cache
                .lock()
                .unwrap()
                .reservations
                .contains_key(&generation)
        );
    }
    let excessive = (0..=rootlight_resolve::TypeScriptConfigInput::MAX_INPUTS)
        .map(|_| RustSourceInput {
            snapshot: source.snapshot.clone(),
            encoding: source.encoding.clone(),
            generated: false,
            origins: Vec::new(),
        })
        .collect::<Vec<_>>();
    let mut excessive_admission_calls = 0;
    assert!(matches!(
        prepare_typescript_config_inputs(document, &excessive, &deadline(), &mut |_| {
            excessive_admission_calls += 1;
            Ok(())
        }),
        Err(FirstSliceError::Limits)
    ));
    assert_eq!(excessive_admission_calls, 0);
    let mut calls = 0;
    assert!(matches!(
        prepare_typescript_config_inputs(
            document,
            std::slice::from_ref(&source),
            &deadline(),
            &mut |_| {
                calls += 1;
                Err(FirstSliceError::BudgetExceeded)
            }
        ),
        Err(FirstSliceError::BudgetExceeded)
    ));
    assert_eq!(calls, 1);
}

#[test]
fn configured_utf16_source_and_config_keep_independent_physical_hashes() {
    for little in [false, true] {
        let fixture = TempDir::new().unwrap();
        let source = "// λ🙂\nimport type { Item } from 'v3/item';\n";
        let config = r#"{"compilerOptions":{"paths":{"v3/*":["src/*"]}}}"#;
        let encode = |text: &str| {
            let mut bytes = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in text.encode_utf16() {
                bytes.extend_from_slice(&if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            bytes
        };
        let source_bytes = encode(source);
        let config_bytes = encode(config);
        fs::create_dir_all(fixture.path().join("src")).unwrap();
        fs::write(fixture.path().join("client.ts"), &source_bytes).unwrap();
        fs::write(fixture.path().join("tsconfig.json"), &config_bytes).unwrap();
        fs::write(
            fixture.path().join("src/item.ts"),
            "export type Item = { value: number };\n",
        )
        .unwrap();
        let mut service = FirstSliceService::new(2).unwrap();
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        assert_eq!(
            configured_target(document, "v3/item"),
            Some("src/item.ts".to_owned())
        );
        let client = document
            .files
            .iter()
            .find(|row| row.path == "client.ts")
            .unwrap();
        let config_file = document
            .files
            .iter()
            .find(|row| row.path == "tsconfig.json")
            .unwrap();
        assert_eq!(client.content_hash, content_hash(&source_bytes));
        assert_eq!(config_file.content_hash, content_hash(&config_bytes));
        let envelope = document
            .extensions
            .iter()
            .find(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
            .unwrap();
        let site = document
            .occurrences
            .iter()
            .find(|row| row.source == *envelope.evidence.source.as_ref().unwrap())
            .unwrap();
        assert_eq!(
            site.syntactic_text_hash,
            content_hash(b"import type { Item } from 'v3/item';")
        );
        assert_ne!(site.syntactic_text_hash, client.content_hash);
        let literal = rootlight_ir::decode_typescript_module_import_envelope(envelope)
            .unwrap()
            .literal;
        let offset = source.find("'v3/item'").unwrap();
        let start = 2 + source[..offset].encode_utf16().count() * 2;
        assert_eq!(literal.start_byte(), u64::try_from(start).unwrap());
        assert_eq!(
            literal.end_byte(),
            u64::try_from(start + "'v3/item'".encode_utf16().count() * 2).unwrap()
        );
    }
}

fn assert_inherited_import_at(
    document: &NormalizedIrDocument,
    importer: &str,
    module: &str,
    expected: Option<&str>,
    configs: &[&str],
) {
    let file = document
        .files
        .iter()
        .find(|file| file.path == importer)
        .unwrap();
    let claims: Vec<_> = document
        .extensions
        .iter()
        .filter(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .filter(|row| {
            row.evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == file.id)
        })
        .filter(|row| {
            rootlight_ir::decode_typescript_module_import_envelope(row)
                .unwrap()
                .module
                == module
        })
        .collect();
    assert_eq!(claims.len(), 1, "{importer}: {module}");
    let source = claims[0].evidence.source.as_ref().unwrap();
    let site = document
        .occurrences
        .iter()
        .find(|row| row.source == *source && row.syntax_kind == "typescript.native_import.import")
        .unwrap();
    let edges: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Imports
                && edge.subject == RelationEndpoint::Occurrence(site.id)
        })
        .collect();
    if let Some(expected) = expected {
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("inherited or directory module is unavailable: {importer}")
        };
        let target = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(target.kind, EntityKind::Module);
        let target_file = document
            .files
            .iter()
            .find(|file| target.container == Some(rootlight_ir::ContainerRef::File(file.id)))
            .unwrap();
        assert_eq!(target_file.path, expected);
        assert_eq!(target.evidence.source, target_file.evidence.source);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].object, RelationEndpoint::Entity(symbol));
        let proof = document
            .provenance
            .iter()
            .find(|row| row.id == site.provenance)
            .unwrap();
        for path in configs {
            let config = document
                .files
                .iter()
                .find(|file| file.path == *path)
                .unwrap();
            let source = config.evidence.source.as_ref().unwrap();
            assert_eq!(source.generation(), document.generation);
            assert_eq!(source.content_hash(), config.content_hash);
            assert!(
                proof.evidence_sources.contains(source),
                "missing current config: {path}"
            );
            assert!(
                proof
                    .derivation_parents
                    .contains(&rootlight_ir::FactRef::File(config.id))
            );
        }
    } else {
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        assert!(edges.is_empty());
    }
}

#[test]
fn vue_three_original_test_configs_inherit_the_root_module_mappings() {
    let fixture = TempDir::new().unwrap();
    for (path, bytes) in [
        ("tsconfig.json", include_bytes!("../../tests/fixtures/vue_aliases/tsconfig.json").as_slice()),
        ("test/tsconfig.json", include_bytes!("../../tests/fixtures/vue_aliases/test/tsconfig.json").as_slice()),
        ("packages/server-renderer/test/tsconfig.json", include_bytes!("../../tests/fixtures/vue_aliases/packages/server-renderer/test/tsconfig.json").as_slice()),
        ("packages/compiler-sfc/test/tsconfig.json", include_bytes!("../../tests/fixtures/vue_aliases/packages/compiler-sfc/test/tsconfig.json").as_slice()),
        ("test/unit/modules/vdom/patch/element.spec.ts", include_bytes!("../../tests/fixtures/vue_aliases/test/unit/modules/vdom/patch/element.spec.ts").as_slice()),
        ("src/core/vdom/vnode.ts", include_bytes!("../../tests/fixtures/vue_aliases/src/core/vdom/vnode.ts").as_slice()),
        ("packages/server-renderer/test/compile-with-webpack.ts", include_bytes!("../../tests/fixtures/vue_aliases/packages/server-renderer/test/compile-with-webpack.ts").as_slice()),
        ("packages/server-renderer/src/create-renderer.ts", include_bytes!("../../tests/fixtures/vue_aliases/packages/server-renderer/src/create-renderer.ts").as_slice()),
        ("packages/compiler-sfc/test/compileTemplate.spec.ts", include_bytes!("../../tests/fixtures/vue_aliases/packages/compiler-sfc/test/compileTemplate.spec.ts").as_slice()),
        ("src/platforms/web/entry-runtime-with-compiler.ts", include_bytes!("../../tests/fixtures/vue_aliases/src/platforms/web/entry-runtime-with-compiler.ts").as_slice()),
    ] {
        let target = fixture.path().join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, bytes).unwrap();
    }
    let mut service = FirstSliceService::new(3).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    for (path, module, target, child) in [
        (
            "test/unit/modules/vdom/patch/element.spec.ts",
            "core/vdom/vnode",
            "src/core/vdom/vnode.ts",
            "test/tsconfig.json",
        ),
        (
            "packages/server-renderer/test/compile-with-webpack.ts",
            "server/create-renderer",
            "packages/server-renderer/src/create-renderer.ts",
            "packages/server-renderer/test/tsconfig.json",
        ),
        (
            "packages/compiler-sfc/test/compileTemplate.spec.ts",
            "vue",
            "src/platforms/web/entry-runtime-with-compiler.ts",
            "packages/compiler-sfc/test/tsconfig.json",
        ),
    ] {
        assert_inherited_import_at(
            snapshot.document(),
            path,
            module,
            Some(target),
            &[child, "tsconfig.json"],
        );
    }
    assert_eq!(
        service
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        receipt
    );
}

#[test]
fn inherited_config_only_remap_cycle_removal_restore_and_reopen_retract_stale_edges() {
    const FIRST: &str = r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/first/*"]}}}"#;
    const OTHER: &str = r#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/other/*"]}}}"#;
    const CHILD: &str = r#"{"extends":"../tsconfig.json","compilerOptions":{"types":["node"]}}"#;
    let fixture = TempDir::new().unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    write_language_fixture(
        fixture.path(),
        &[
            (
                "test/main.ts",
                "import type {Item} from 'v3/item';\nexport const written = 1;\n",
            ),
            (
                "src/first/item.ts",
                "export type Item = { first: number };\n",
            ),
            (
                "src/other/item.ts",
                "export type Item = { other: number };\n",
            ),
            ("tsconfig.json", FIRST),
            ("test/tsconfig.json", CHILD),
        ],
    );
    let mut service = FirstSliceService::new_durable(16, paths.state_dir(), &deadline()).unwrap();
    let mut ids = None;
    let mut receipts = Vec::new();
    for (root, child, expected) in [
        (Some(FIRST), CHILD, Some("src/first/item.ts")),
        (Some(OTHER), CHILD, Some("src/other/item.ts")),
        (Some(OTHER), r#"{"extends":"./tsconfig.json"}"#, None),
        (None, CHILD, None),
        (Some(FIRST), CHILD, Some("src/first/item.ts")),
    ] {
        if let Some(root) = root {
            fs::write(fixture.path().join("tsconfig.json"), root).unwrap();
        } else {
            fs::remove_file(fixture.path().join("tsconfig.json")).unwrap();
        }
        fs::write(fixture.path().join("test/tsconfig.json"), child).unwrap();
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_inherited_import_at(
            snapshot.document(),
            "test/main.ts",
            "v3/item",
            expected,
            &["test/tsconfig.json", "tsconfig.json"],
        );
        let current: BTreeSet<_> = snapshot
            .document()
            .entities
            .iter()
            .filter(|entity| entity.language == "typescript")
            .map(|entity| entity.id)
            .collect();
        if let Some(ids) = &ids {
            assert_eq!(&current, ids);
        } else {
            ids = Some(current);
        }
        drop(snapshot);
        assert_eq!(
            service
                .index_repository(fixture.path(), &deadline())
                .unwrap(),
            receipt
        );
        let rebuilt = service
            .prepare_repository_with_options(
                fixture.path(),
                FirstSliceIndexOptions::clean_rebuild(FirstSliceIndexMode::Structural),
                &deadline(),
            )
            .unwrap();
        let rebuilt = service
            .publish_prepared_with_metrics(rebuilt, &deadline())
            .unwrap();
        assert_eq!(rebuilt.receipt().logical_snapshot, receipt.logical_snapshot);
        receipts.push((receipt, expected));
    }
    let last = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    drop(service);
    let mut reopened = FirstSliceService::new_durable(16, paths.state_dir(), &deadline()).unwrap();
    for (receipt, expected) in &receipts {
        let snapshot = reopened
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_inherited_import_at(
            snapshot.document(),
            "test/main.ts",
            "v3/item",
            *expected,
            &["test/tsconfig.json", "tsconfig.json"],
        );
    }
    assert_eq!(
        reopened
            .index_repository(fixture.path(), &deadline())
            .unwrap(),
        last
    );
}

#[test]
fn vue_original_dot_imports_select_only_their_physical_directory_modules() {
    for (importer, source, target, target_bytes, literal_offset) in [
        (
            "packages/server-renderer/types/test.ts",
            include_bytes!(
                "../../tests/fixtures/vue_aliases/packages/server-renderer/types/test.ts"
            )
            .as_slice(),
            "packages/server-renderer/types/index.d.ts",
            include_bytes!(
                "../../tests/fixtures/vue_aliases/packages/server-renderer/types/index.d.ts"
            )
            .as_slice(),
            288_usize,
        ),
        (
            "packages/template-compiler/types/test.ts",
            include_bytes!(
                "../../tests/fixtures/vue_aliases/packages/template-compiler/types/test.ts"
            )
            .as_slice(),
            "packages/template-compiler/types/index.d.ts",
            include_bytes!(
                "../../tests/fixtures/vue_aliases/packages/template-compiler/types/index.d.ts"
            )
            .as_slice(),
            167_usize,
        ),
    ] {
        let fixture = TempDir::new().unwrap();
        for (path, bytes) in [(importer, source), (target, target_bytes)] {
            let path = fixture.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mut service = FirstSliceService::new(2).unwrap();
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_inherited_import_at(snapshot.document(), importer, ".", Some(target), &[]);
        assert_eq!(&source[literal_offset..literal_offset + 3], b"'.'");
        let file = snapshot
            .document()
            .files
            .iter()
            .find(|file| file.path == importer)
            .unwrap();
        assert_eq!(file.content_hash, content_hash(source));
        let claim = snapshot
            .document()
            .extensions
            .iter()
            .filter(|row| row.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
            .filter(|row| {
                row.evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == file.id)
            })
            .map(|row| rootlight_ir::decode_typescript_module_import_envelope(row).unwrap())
            .find(|claim| claim.module == ".")
            .unwrap();
        assert_eq!(
            claim.literal.start_byte(),
            u64::try_from(literal_offset).unwrap()
        );
        assert_eq!(
            claim.literal.end_byte(),
            u64::try_from(literal_offset + 3).unwrap()
        );
    }
}

fn module_name_state(
    service: &FirstSliceService,
    generation: GenerationId,
    sources: &[(&str, &str)],
    names: [&str; 4],
    exported: bool,
) -> serde_json::Value {
    let [original, public, local, published] = names;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    assert!(
        document
            .diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback"))
    );
    let files = sources
        .iter()
        .map(|(path, bytes)| {
            let file = document
                .files
                .iter()
                .find(|file| file.path == *path)
                .unwrap();
            assert_eq!(file.content_hash, content_hash(bytes.as_bytes()), "{path}");
            assert_eq!(file.byte_length, u64::try_from(bytes.len()).unwrap());
            (*path, file)
        })
        .collect::<BTreeMap<_, _>>();
    let origin = files["src/origin.ts"];
    let targets = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Function
                && entity.canonical_name == original
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == origin.id)
        })
        .map(|entity| {
            let source = entity.evidence.source.as_ref().unwrap();
            assert_eq!(source.generation(), generation);
            assert_eq!(source.content_hash(), origin.content_hash);
            entity.id
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(targets.len(), 3, "three source-owned overload declarations");
    let expected = if exported { targets } else { BTreeSet::new() };
    let client = sources
        .iter()
        .find(|(path, _)| *path == "src/client.ts")
        .unwrap()
        .1;
    let barrel = sources
        .iter()
        .find(|(path, _)| *path == "src/barrel.ts")
        .unwrap()
        .1;
    let fields = [
        (
            "src/client.ts",
            client.find(public).unwrap(),
            public,
            "typescript.import_name.reference",
            OccurrenceRole::Reference,
        ),
        (
            "src/client.ts",
            client.find(public).unwrap(),
            public,
            "typescript.import_name.reference",
            OccurrenceRole::ImportUse,
        ),
        (
            "src/barrel.ts",
            barrel.find(original).unwrap(),
            original,
            "typescript.export_name.reference",
            OccurrenceRole::Reference,
        ),
        (
            "src/barrel.ts",
            barrel.find(public).unwrap(),
            public,
            "typescript.export_name.reference",
            OccurrenceRole::Reference,
        ),
        (
            "src/client.ts",
            client.rfind(local).unwrap(),
            local,
            "typescript.export_local.reference",
            OccurrenceRole::Reference,
        ),
        (
            "src/client.ts",
            client.find(published).unwrap(),
            published,
            "typescript.export_name.reference",
            OccurrenceRole::Reference,
        ),
    ];
    let mut state = Vec::new();
    for (path, start, spelling, syntax, role) in fields {
        let file = files[path];
        let span = SourceSpan::new(
            file.id,
            u64::try_from(start).unwrap(),
            u64::try_from(start + spelling.len()).unwrap(),
        )
        .unwrap();
        let sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span() == span && site.syntax_kind == syntax && site.role == role
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1, "{path} {syntax} {role:?} {spelling}");
        let site = sites[0];
        assert_eq!(site.source.content_hash(), file.content_hash);
        assert_eq!(site.source.generation(), generation);
        assert_eq!(site.syntactic_text_hash, content_hash(spelling.as_bytes()));
        let actual = match &site.target {
            OccurrenceTarget::Resolved { symbol } => BTreeSet::from([*symbol]),
            OccurrenceTarget::Candidates {
                symbols,
                total_count,
                completeness,
            } => {
                assert_eq!(*total_count, 3, "{path} {syntax} {role:?}");
                assert_eq!(*completeness, CoverageStatus::Complete);
                symbols.iter().copied().collect()
            }
            OccurrenceTarget::Unresolved { .. } => BTreeSet::new(),
        };
        assert_eq!(actual, expected, "{path} {syntax} {role:?} {spelling}");
        let producer = document
            .provenance
            .iter()
            .find(|row| row.id == site.provenance)
            .unwrap();
        assert_ne!(producer.producer.name(), "rootlight-resolve");
        if !exported {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(
                document
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.source == site.source && gap.detail.contains("target")),
                "missing explicit target gap for {spelling}"
            );
        }
        state.push(serde_json::json!({
            "path": path, "span": span, "spelling": spelling, "syntax": syntax,
            "role": role, "target": site.target, "confidence": site.confidence,
            "hash": site.source.content_hash(),
        }));
    }
    let definition_start = client.find(local).unwrap();
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| {
            site.file == files["src/client.ts"].id
                && site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == u64::try_from(definition_start).unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        definitions.len(),
        1,
        "the written local alias remains a Definition"
    );
    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
        panic!("the local alias retains its own Import identity")
    };
    let alias = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(alias.kind, EntityKind::Import);
    assert_eq!(alias.canonical_name, local);
    assert!(!expected.contains(&symbol));
    assert_eq!(
        configured_target(document, "@core/barrel"),
        Some("src/barrel.ts".into())
    );
    serde_json::json!({"fields": state, "alias": symbol})
}

#[test]
fn deep_module_name_fields_keep_export_origins_through_edit_restore_and_reopen() {
    for (prefix, names) in [
        ("", ["dispatch", "route", "invoke", "publishedInvoke"]),
        (
            "// λ😀 module field prefix\n",
            ["deliver", "entry", "act", "publishedAction"],
        ),
    ] {
        let [original, public, local, published] = names;
        let fixture = durable_test_tempdir();
        let storage = durable_test_tempdir();
        let paths = RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime"))
            .unwrap();
        paths.prepare_owner().unwrap();
        let origin = format!(
            "{prefix}export function {original}(value: number): number;\nexport function {original}(value: string): string;\nexport function {original}(value: any): any {{ return value; }}\n"
        );
        let hidden = origin.replace("export function", "function");
        let barrel = format!("{prefix}export {{ {original} as {public} }} from './origin';\n");
        let client = format!(
            "{prefix}import {{ {public} as {local} }} from '@core/barrel';\nexport {{ {local} as {published} }};\n"
        );
        let distractors = format!(
            "{prefix}export function {original}() {{ return 1; }}\nexport function {public}() {{ return 2; }}\nexport function {local}() {{ return 3; }}\n"
        );
        let aliases = format!(
            "{prefix}import {{ ghost as {original} }} from './missing-one';\nimport {{ ghost as {public} }} from './missing-two';\nimport {{ ghost as {local} }} from './missing-three';\n"
        );
        let config = r#"{"compilerOptions":{"baseUrl":".","paths":{"@core/*":["src/*"]}}}"#;
        write_language_fixture(
            fixture.path(),
            &[
                ("src/origin.ts", &origin),
                ("src/barrel.ts", &barrel),
                ("src/client.ts", &client),
                ("src/distractors.ts", &distractors),
                ("src/distractor_aliases.ts", &aliases),
                ("tsconfig.json", config),
            ],
        );
        let open = || {
            FirstSliceService::new_durable_with_project_analyzer(
                8,
                paths.state_dir(),
                Arc::new(SourceBackedModuleNamesProject),
                &deadline(),
            )
            .unwrap()
        };
        let mut service = open();
        let mut original_state = None;
        let mut first_generation = None;
        for (source, exported) in [(&origin, true), (&hidden, false), (&origin, true)] {
            fs::write(fixture.path().join("src/origin.ts"), source).unwrap();
            let sources = [
                ("src/origin.ts", source.as_str()),
                ("src/barrel.ts", barrel.as_str()),
                ("src/client.ts", client.as_str()),
                ("src/distractors.ts", distractors.as_str()),
                ("src/distractor_aliases.ts", aliases.as_str()),
                ("tsconfig.json", config),
            ];
            let receipt = service
                .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
                .unwrap();
            assert!(
                receipt
                    .diagnostics
                    .iter()
                    .all(|row| !row.code.ends_with("-fallback")),
                "TypeScript project analysis must complete without fallback"
            );
            assert!(
                service
                    .active_generation_is_deep(receipt.repository)
                    .unwrap()
            );
            let state = module_name_state(&service, receipt.generation, &sources, names, exported);
            if exported {
                if let Some(original) = &original_state {
                    assert_eq!(&state, original);
                } else {
                    original_state = Some(state.clone());
                    first_generation = Some(receipt.generation);
                }
            } else {
                assert_ne!(Some(receipt.generation), first_generation);
            }
            assert_eq!(
                service
                    .index_repository_with_mode(
                        fixture.path(),
                        FirstSliceIndexMode::Deep,
                        &deadline()
                    )
                    .unwrap()
                    .generation,
                receipt.generation
            );
            drop(service);
            service = open();
            assert_eq!(
                module_name_state(&service, receipt.generation, &sources, names, exported),
                state
            );
            assert_eq!(
                service
                    .index_repository_with_mode(
                        fixture.path(),
                        FirstSliceIndexMode::Deep,
                        &deadline()
                    )
                    .unwrap()
                    .generation,
                receipt.generation
            );
        }
    }
}
