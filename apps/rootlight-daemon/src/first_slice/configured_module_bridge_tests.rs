//! Configured module bridges must survive adaptive and initial partition boundaries.
//! The service callback supplies genuine immutable inputs without launching an adapter.

use super::*;
use std::fs;
use tempfile::TempDir;

const PROVIDER_PATH: &str = "src/engine/origin.ts";
const OTHER_PROVIDER_PATH: &str = "src/unrelated/origin.ts";
const CONSUMER_PATH: &str = "test/client.ts";
const PROVIDER: &str = concat!(
    "export function apply(value: number): number;\n",
    "export function apply(value: string): string;\n",
    "export function apply(value: any): any { return value; }\n",
);
const CONSUMER: &str = "import { apply as invoke } from 'engine/origin';\ninvoke(1);\n";
const TYPE_PROVIDER: &str = "export interface Shape { live: boolean }\n";
const TYPE_CONSUMER: &str =
    "import type { Shape as LocalShape } from 'engine/origin';\nexport type Result = LocalShape;\n";
const ROOT_CONFIG: &str =
    r#"{"compilerOptions":{"baseUrl":".","paths":{"engine/*":["src/engine/*"]}}}"#;
const CHILD_CONFIG: &str = r#"{"extends":"../tsconfig.json","compilerOptions":{"types":[]}}"#;

fn resolution_manifest(root_hash: ContentHash) -> Vec<u8> {
    let configs = serde_json::json!({"configs": [
        {"path":"tsconfig.json","content_hash":root_hash,"content":ROOT_CONFIG},
        {"path":"test/tsconfig.json","content_hash":content_hash(CHILD_CONFIG.as_bytes()),"content":CHILD_CONFIG},
    ]});
    let mut manifest = b"configured-module-bridge-fixture".to_vec();
    manifest.extend_from_slice(PROJECT_MODULE_RESOLUTION_MARKER);
    manifest.extend_from_slice(&serde_json::to_vec(&configs).unwrap());
    manifest
}

fn input(index: u64, path: &str, source: &[u8]) -> adapter::ProjectInput {
    let mut file = vec![0; 20];
    file[..8].copy_from_slice(&index.to_le_bytes());
    adapter::ProjectInput {
        file: Some(common::FileId { value: file }),
        path: path.to_owned(),
        language: "typescript".to_owned(),
        source_digest: Some(common::ContentHash {
            value: content_hash(source).as_bytes().to_vec(),
        }),
        source: source.to_vec(),
        generated: false,
        origins: Vec::new(),
    }
}

fn assert_exact_bridge(
    bridges: &[ProjectSupplementalPartition],
    expected: &[adapter::ProjectInput],
) {
    let [bridge] = bridges else {
        panic!("one configured dependency must produce one full-source bridge");
    };
    assert!(bridge.prefixes.is_empty());
    assert_eq!(bridge.inputs.as_slice(), expected);
    assert!(
        bridge
            .inputs
            .iter()
            .map(|input| input.source.len())
            .sum::<usize>()
            <= PROJECT_ADAPTER_PARTITION_CONTEXT_BYTES
    );
    assert!(bridge.inputs.len() <= PROJECT_ADAPTER_PARTITION_CONTEXT_FILES);
}

#[test]
fn bounded_partition_preserves_configured_module_alias_context() {
    let inputs = vec![
        input(1, PROVIDER_PATH, PROVIDER.as_bytes()),
        input(2, OTHER_PROVIDER_PATH, PROVIDER.as_bytes()),
        input(3, CONSUMER_PATH, CONSUMER.as_bytes()),
    ];
    for (root_hash, expected) in [
        (content_hash(ROOT_CONFIG.as_bytes()), true),
        (content_hash(b"different configuration"), false),
    ] {
        let manifest = resolution_manifest(root_hash);
        let resolution = Arc::new(ProjectModuleResolution::from_manifest(
            &manifest,
            SemanticProjectLanguage::TypeScript,
        ));
        assert_eq!(
            resolution.candidates(CONSUMER_PATH, "engine/origin"),
            expected.then(|| vec!["src/engine/origin".to_owned()])
        );
        let mut planner = ProjectIncludeBridgePlanner::new(manifest.len(), 0)
            .unwrap()
            .with_module_resolution(Some(resolution));
        planner
            .scan_bounded_partition(&inputs, &Cancellation::new())
            .unwrap();
        let bridges = planner.finish(&Cancellation::new()).unwrap();
        if expected {
            assert_exact_bridge(&bridges, &[inputs[0].clone(), inputs[2].clone()]);
        } else {
            assert!(
                bridges.is_empty(),
                "a stale configuration has no path authority"
            );
        }
    }
}

#[test]
fn bounded_partition_preserves_unused_named_type_import() {
    let manifest = resolution_manifest(content_hash(ROOT_CONFIG.as_bytes()));
    let resolution = Arc::new(ProjectModuleResolution::from_manifest(
        &manifest,
        SemanticProjectLanguage::TypeScript,
    ));
    for (source, expected) in [
        ("import type { Shape } from 'engine/origin';\n", true),
        ("import type Shape from 'engine/origin';\n", false),
        ("export type { Shape } from 'engine/origin';\n", false),
        ("import 'engine/origin';\n", false),
        ("const source = import('engine/origin');\n", false),
    ] {
        let inputs = vec![
            input(1, PROVIDER_PATH, TYPE_PROVIDER.as_bytes()),
            input(2, CONSUMER_PATH, source.as_bytes()),
        ];
        let mut planner = ProjectIncludeBridgePlanner::new(manifest.len(), 0)
            .unwrap()
            .with_module_resolution(Some(resolution.clone()));
        planner
            .scan_bounded_partition(&inputs, &Cancellation::new())
            .unwrap();
        let bridges = planner.finish(&Cancellation::new()).unwrap();
        if expected {
            assert_exact_bridge(&bridges, &inputs);
        } else {
            assert!(bridges.is_empty(), "unexpected bridge for {source:?}");
        }
    }
}

struct PlanningObservation {
    roots: BTreeMap<String, usize>,
    bytes_through_consumer: usize,
    maximum_scan_bytes: usize,
    expected_inputs: Vec<adapter::ProjectInput>,
    bridges: Vec<ProjectSupplementalPartition>,
}

struct PlanningProbe {
    observations: Arc<Mutex<Vec<PlanningObservation>>>,
}

impl FirstSliceProjectAnalyzer for PlanningProbe {
    fn provider_identity(&self) -> ContentHash {
        content_hash(b"configured-module-planning-probe")
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        let mut ordered = request.inputs().iter().collect::<Vec<_>>();
        ordered.sort_unstable_by(|left, right| left.path().cmp(right.path()));
        let sizing = build_project_analysis_request(
            &request,
            &[1; ADAPTER_NONCE_BYTES],
            &[2; ADAPTER_NONCE_BYTES],
            request.build_context(),
            Vec::new(),
        );
        let payload_bytes = project_analysis_request_payload_bytes(&sizing);
        let mut buffer = ProjectPartitionBuffer::new(
            payload_bytes,
            request.context_manifest().len(),
            project_adapter_partition_file_limit(request.language(), ordered.len()),
        )?;
        let mut batches = Vec::new();
        let mut expected_inputs = Vec::new();
        for source in &ordered {
            let wire = project_input_to_wire(&request, source)?;
            if matches!(source.path(), PROVIDER_PATH | CONSUMER_PATH) {
                expected_inputs.push(wire.clone());
            }
            if let Some(rejected) = buffer.try_push(wire)? {
                batches.push(buffer.take());
                if buffer.try_push(rejected)?.is_some() {
                    return Err(FirstSliceProjectAnalysisError::Analysis);
                }
            }
        }
        batches.push(buffer.take());
        let partitions = batches
            .iter()
            .enumerate()
            .flat_map(|(root, batch)| batch.iter().map(move |input| (input.path.as_str(), root)))
            .collect::<BTreeMap<_, _>>();
        let roots = partitions
            .iter()
            .map(|(path, root)| ((*path).to_owned(), *root))
            .collect();
        let consumer_bytes = ordered
            .iter()
            .find(|input| input.path() == CONSUMER_PATH)
            .unwrap()
            .source()
            .len();
        let bytes_through_consumer = ordered
            .iter()
            .filter(|input| (input.source().len(), input.path()) <= (consumer_bytes, CONSUMER_PATH))
            .map(|input| input.source().len())
            .sum();
        let maximum_scan_bytes = usize::try_from(PROJECT_ADAPTER_PARTITION_SOURCE_BYTES)
            .unwrap()
            .saturating_sub(request.context_manifest().len());
        let resolution = Arc::new(ProjectModuleResolution::from_manifest(
            request.context_manifest(),
            SemanticProjectLanguage::TypeScript,
        ));
        assert_eq!(
            resolution.candidates(CONSUMER_PATH, "engine/origin"),
            Some(vec!["src/engine/origin".to_owned()])
        );
        let mut bridges = Vec::new();
        for_each_ecmascript_bridge_wave(&request, &ordered, &partitions, cancellation, |wave| {
            bridges.extend(wave);
            Ok(())
        })?;
        self.observations.lock().unwrap().push(PlanningObservation {
            roots,
            bytes_through_consumer,
            maximum_scan_bytes,
            expected_inputs,
            bridges,
        });
        // The probe observes planning only; the service retains its ordinary fallback.
        Err(FirstSliceProjectAnalysisError::Analysis)
    }
}

#[test]
fn top_level_configured_bridge_reaches_consumer_after_discovery_window() {
    assert_configured_bridge_after_discovery_window(PROVIDER, CONSUMER);
}

#[test]
fn top_level_configured_bridge_reaches_named_type_import_after_discovery_window() {
    assert_configured_bridge_after_discovery_window(TYPE_PROVIDER, TYPE_CONSUMER);
}

fn assert_configured_bridge_after_discovery_window(provider: &str, consumer_source: &str) {
    let fixture = TempDir::new().unwrap();
    let noise_bytes = PROJECT_ADAPTER_PARTITION_CONTEXT_BYTES / 16;
    let noise = format!("/*{}*/\n", " ".repeat(noise_bytes));
    let consumer = format!("{consumer_source}/*{}*/\n", " ".repeat(noise.len() * 2));
    let mut files = vec![
        (PROVIDER_PATH.to_owned(), provider.to_owned()),
        (OTHER_PROVIDER_PATH.to_owned(), provider.to_owned()),
        (CONSUMER_PATH.to_owned(), consumer.clone()),
        ("tsconfig.json".to_owned(), ROOT_CONFIG.to_owned()),
        ("test/tsconfig.json".to_owned(), CHILD_CONFIG.to_owned()),
    ];
    for index in 0..PROJECT_ADAPTER_PARTITION_FILES {
        files.push((format!("src/noise/{index:04}.ts"), noise.clone()));
    }
    assert!(noise.len() < consumer.len());
    assert!(provider.len() + consumer.len() <= PROJECT_ADAPTER_PARTITION_CONTEXT_BYTES);
    for (path, source) in &files {
        let path = fixture.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    let storage = TempDir::new().unwrap();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let observations = Arc::new(Mutex::new(Vec::new()));
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(PlanningProbe {
            observations: Arc::clone(&observations),
        }),
        &cancellation,
    )
    .unwrap();
    service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &cancellation)
        .unwrap();
    let observations = observations.lock().unwrap();
    let [observed] = observations.as_slice() else {
        panic!("one TypeScript project request must reach the planning probe");
    };
    assert_ne!(observed.roots[PROVIDER_PATH], observed.roots[CONSUMER_PATH]);
    assert!(observed.bytes_through_consumer > observed.maximum_scan_bytes);
    assert_eq!(observed.expected_inputs.len(), 2);
    assert_exact_bridge(&observed.bridges, &observed.expected_inputs);
}

#[derive(Clone, Copy)]
enum EmitMode {
    Complete,
    Fail,
    Cancel,
}

#[derive(Default)]
struct StreamObservation {
    wave_pairs: Vec<usize>,
    providers: BTreeMap<String, usize>,
    completed: bool,
    emitter_error: bool,
    cancelled: bool,
}

struct StreamProbe {
    mode: EmitMode,
    input_pins: BTreeMap<String, (usize, ContentHash)>,
    observation: Arc<Mutex<Option<StreamObservation>>>,
}

impl FirstSliceProjectAnalyzer for StreamProbe {
    fn provider_identity(&self) -> ContentHash {
        content_hash(b"configured-module-stream-probe")
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        let mut ordered = request.inputs().iter().collect::<Vec<_>>();
        ordered.sort_unstable_by(|left, right| left.path().cmp(right.path()));
        assert_eq!(
            ordered
                .iter()
                .map(|input| (
                    input.path().to_owned(),
                    (input.source().len(), input.content_hash())
                ))
                .collect::<BTreeMap<_, _>>(),
            self.input_pins
        );
        let partitions = ordered
            .iter()
            .map(|input| (input.path(), usize::from(input.path() == CONSUMER_PATH)))
            .collect::<BTreeMap<_, _>>();
        let expected = ordered
            .iter()
            .map(|input| project_input_to_wire(&request, input).map(|wire| (input.path(), wire)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let sizing = build_project_analysis_request(
            &request,
            &[1; ADAPTER_NONCE_BYTES],
            &[2; ADAPTER_NONCE_BYTES],
            request.build_context(),
            Vec::new(),
        );
        let payload_bytes = project_analysis_request_payload_bytes(&sizing);
        let mut observed = StreamObservation::default();
        let result = for_each_ecmascript_bridge_wave(
            &request,
            &ordered,
            &partitions,
            cancellation,
            |wave| {
                let mut pairs = 0;
                for bridge in wave {
                    assert!(bridge.prefixes.is_empty());
                    assert!(bridge.inputs.len() <= PROJECT_ADAPTER_PARTITION_CONTEXT_FILES);
                    assert!(
                        bridge
                            .inputs
                            .iter()
                            .map(|input| input.source.len())
                            .sum::<usize>()
                            <= PROJECT_ADAPTER_PARTITION_CONTEXT_BYTES
                    );
                    assert!(project_include_request_fits(payload_bytes, &bridge.inputs));
                    assert_eq!(
                        bridge
                            .inputs
                            .iter()
                            .filter(|input| input.path == CONSUMER_PATH)
                            .count(),
                        1
                    );
                    for input in bridge.inputs {
                        assert_eq!(Some(&input), expected.get(input.path.as_str()));
                        if input.path != CONSUMER_PATH {
                            *observed.providers.entry(input.path).or_default() += 1;
                            pairs += 1;
                        }
                    }
                }
                assert!(pairs > 0 && pairs <= PROJECT_ADAPTER_PARTITION_CONTEXT_REFERENCES);
                observed.wave_pairs.push(pairs);
                match self.mode {
                    EmitMode::Complete => Ok(()),
                    EmitMode::Fail => Err(FirstSliceProjectAnalysisError::Analysis),
                    EmitMode::Cancel => {
                        assert!(cancellation.cancel(CancellationReason::ParentCancelled));
                        Ok(())
                    }
                }
            },
        );
        observed.completed = result.is_ok();
        observed.emitter_error = matches!(result, Err(FirstSliceProjectAnalysisError::Analysis));
        observed.cancelled = matches!(result, Err(FirstSliceProjectAnalysisError::Cancelled(_)));
        *self.observation.lock().unwrap() = Some(observed);
        result?;
        Err(FirstSliceProjectAnalysisError::Analysis)
    }
}

fn observe_stream(files: &[(String, String)], mode: EmitMode) -> StreamObservation {
    let fixture = TempDir::new().unwrap();
    for (path, source) in files
        .iter()
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .chain([
            ("tsconfig.json", ROOT_CONFIG),
            ("test/tsconfig.json", CHILD_CONFIG),
        ])
    {
        let path = fixture.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    let storage = TempDir::new().unwrap();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let observation = Arc::new(Mutex::new(None));
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(StreamProbe {
            mode,
            input_pins: files
                .iter()
                .map(|(path, source)| {
                    (
                        path.clone(),
                        (source.len(), content_hash(source.as_bytes())),
                    )
                })
                .collect(),
            observation: Arc::clone(&observation),
        }),
        &cancellation,
    )
    .unwrap();
    let indexed = service.index_repository_with_mode(
        fixture.path(),
        FirstSliceIndexMode::Deep,
        &cancellation,
    );
    if matches!(mode, EmitMode::Cancel) {
        assert!(matches!(indexed, Err(FirstSliceError::Cancelled(_))));
    } else {
        indexed.unwrap();
    }
    observation.lock().unwrap().take().unwrap()
}

fn capacity_fixture() -> Vec<(String, String)> {
    let mut consumer = String::new();
    let mut uses = String::new();
    let mut files = Vec::new();
    for index in 0..=PROJECT_ADAPTER_PARTITION_CONTEXT_REFERENCES {
        consumer.push_str(&format!(
            "import {{ value as remote_{index:04} }} from 'engine/provider_{index:04}';\n"
        ));
        uses.push_str(&format!("remote_{index:04}();\n"));
        files.push((
            format!("src/engine/provider_{index:04}.ts"),
            "export function value() {}\n".to_owned(),
        ));
    }
    consumer.push_str(&uses);
    consumer.push_str("import { value as repeated } from 'engine/provider_0000';\nrepeated();\n");
    files.push((CONSUMER_PATH.to_owned(), consumer));
    files
}

#[test]
fn configured_bridge_waves_conserve_pairs_across_capacity_and_duplicate_imports() {
    let files = capacity_fixture();
    let observed = observe_stream(&files, EmitMode::Complete);
    assert!(observed.completed);
    assert_eq!(
        observed.wave_pairs,
        [PROJECT_ADAPTER_PARTITION_CONTEXT_REFERENCES, 1]
    );
    let expected = files
        .iter()
        .filter(|(path, _)| path != CONSUMER_PATH)
        .map(|(path, _)| (path.clone(), 1))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(observed.providers, expected);
}

#[test]
fn configured_bridge_waves_stop_on_emitter_error_and_cancellation() {
    let files = capacity_fixture();
    for mode in [EmitMode::Fail, EmitMode::Cancel] {
        let observed = observe_stream(&files, mode);
        assert!(!observed.completed);
        assert_eq!(
            observed.wave_pairs,
            [PROJECT_ADAPTER_PARTITION_CONTEXT_REFERENCES]
        );
        assert_eq!(observed.emitter_error, matches!(mode, EmitMode::Fail));
        assert_eq!(observed.cancelled, matches!(mode, EmitMode::Cancel));
        assert!(!observed.providers.contains_key(&format!(
            "src/engine/provider_{:04}.ts",
            PROJECT_ADAPTER_PARTITION_CONTEXT_REFERENCES
        )));
    }
}

#[test]
fn configured_bridge_import_cursor_preserves_later_statements() {
    let source = concat!(
        "import { value as first } from 'engine/first';\nfirst();\n",
        "import { value as repeated } from 'engine/first';\nrepeated();\n",
        "import { value as last } from 'engine/last';\nlast();\n",
    );
    let manifest = resolution_manifest(content_hash(ROOT_CONFIG.as_bytes()));
    let resolution =
        ProjectModuleResolution::from_manifest(&manifest, SemanticProjectLanguage::TypeScript);
    let mut offset = 0;
    let mut modules = Vec::new();
    while offset < source.len() {
        let (imports, next) = collect_ecmascript_imports(
            source,
            CONSUMER_PATH,
            offset,
            Some(&resolution),
            1,
            &Cancellation::new(),
        )
        .unwrap();
        assert!(next > offset && next <= source.len());
        assert!(imports.len() <= 1);
        for import in imports {
            assert!(import.occurrence_end.is_some());
            modules.push(import.module);
        }
        offset = next;
    }
    assert_eq!(modules, ["engine/first", "engine/first", "engine/last"]);
}

#[test]
fn configured_bridge_waves_advance_past_intrinsically_oversized_provider() {
    let oversized = format!(
        "export function blocked() {{}}\n/*{}*/\n",
        " ".repeat(usize::try_from(PROJECT_ADAPTER_PARTITION_SOURCE_BYTES).unwrap())
    );
    let files = vec![
        ("src/engine/oversized.ts".to_owned(), oversized),
        (
            "src/engine/valid.ts".to_owned(),
            "export function valid() {}\n".to_owned(),
        ),
        (
            CONSUMER_PATH.to_owned(),
            concat!(
                "import { blocked } from 'engine/oversized';\nblocked();\n",
                "import { valid } from 'engine/valid';\nvalid();\n",
            )
            .to_owned(),
        ),
    ];
    let observed = observe_stream(&files, EmitMode::Complete);
    assert!(observed.completed);
    assert_eq!(observed.wave_pairs, [1]);
    assert_eq!(
        observed.providers,
        BTreeMap::from([("src/engine/valid.ts".to_owned(), 1)])
    );
}
