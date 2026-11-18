//! Computed method source identities survive real project analysis and restore.
//! This admitted test seam does not qualify process isolation or evaluated keys.

use super::*;
use rootlight_ir::{EntityFlag, LexicalEvidenceKind};

const PATH: &str = "methods.ts";
const SOURCE: &str = concat!(
    "export function make(Symbol: any) {\n",
    "  const iterable = {\n",
    "    [Symbol.iterator](value: number) {\n",
    "      const iterator = { next() { return { value } } };\n",
    "      return iterator;\n",
    "    },\n",
    "    [Symbol.iterator](value: number) {\n",
    "      const iterator = { next() { return { value } } };\n",
    "      return iterator;\n",
    "    }\n",
    "  };\n",
    "  return iterable;\n",
    "}\n",
);
const PREFIX: &str = "// λ😀 source prefix\nconst empty = {};\n";
const DEFINITION: &str = "typescript.computed_source_method.definition";
const COMPUTED_METHOD_PRODUCER: &str = "rootlight-typescript-computed-method-test";

struct SourceBackedComputedMethodProject {
    calls: AtomicUsize,
    producer_name: &'static str,
}

/// Reuse one-file real project analysis in sibling source-bundle tests.
/// Fixture admission does not qualify native process isolation.
pub(crate) fn source_project() -> Arc<dyn FirstSliceProjectAnalyzer> {
    source_project_with_producer(COMPUTED_METHOD_PRODUCER)
}

pub(crate) fn source_project_with_producer(
    producer_name: &'static str,
) -> Arc<dyn FirstSliceProjectAnalyzer> {
    Arc::new(SourceBackedComputedMethodProject {
        calls: AtomicUsize::new(0),
        producer_name,
    })
}

impl FirstSliceProjectAnalyzer for SourceBackedComputedMethodProject {
    fn provider_identity(&self) -> ContentHash {
        content_hash(b"source-backed-typescript-computed-method-test")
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
        if request.language() != "typescript" || request.inputs().len() != 1 {
            return Err(FirstSliceProjectAnalysisError::Analysis);
        }
        let input = &request.inputs()[0];
        let snapshot = SourceSnapshot::from_persisted(
            request.repository(),
            RelativePath::parse(Path::new(input.path()))
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            input.file(),
            input.content_hash(),
            input.source().to_vec(),
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
        let source = SourceRef::new(
            request.repository(),
            request.generation(),
            SourceSpan::new(
                input.file(),
                0,
                u64::try_from(input.source().len()).unwrap(),
            )
            .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            input.content_hash(),
            None,
        );
        let sdk_input = ProjectSourceInput::new(
            GenerationBoundSnapshot::new(&snapshot, &source)
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            LanguageId::new("typescript").map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            EncodingId::utf8(),
            input.generated(),
            input.origins().to_vec(),
        );
        let parser = TreeSitterProvider::new(
            parser_config(64 * 1024).map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
        let limits = provider_analysis_limits(
            &analysis_limits(64 * 1024).map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            parser.capabilities(),
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?
        .with_project_limits(
            ProjectAnalysisLimits::new(1, 256 * 1024, 64 * 1024, 64, 128 * 1024, 128, 128)
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
        );
        let context = BuildContextIdentity::new(request.build_context());
        let config = content_hash(request.context_manifest());
        let producer = ProducerIdentity::new(self.producer_name, "1.0.0", config)
            .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
        let analyzer = rootlight_adapters::SemanticProjectAnalyzer::new(
            SemanticProjectLanguage::TypeScript,
            Arc::new(parser),
            producer,
            self.provider_identity(),
            context,
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
        let sdk_request = rootlight_adapter_sdk::ProjectAnalysisRequest::new(
            AnalysisUnitId::new("fixture.computed-methods")
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            BuildTargetId::new("//fixture:computed-methods")
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            context,
            config,
            request.context_manifest(),
            vec![sdk_input],
            AnalysisTier::TierB,
            &limits,
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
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
        // Admission is supplied by this private fixture. Native host isolation
        // is verified separately and is not asserted by the in-process test.
        Ok(FirstSliceProjectAnalysis::new(
            output.document().clone(),
            true,
        ))
    }
}

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    bytes: &[u8],
) -> Vec<(SymbolId, SymbolId, SymbolId, SymbolId)> {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == PATH)
        .unwrap();
    assert_eq!(file.content_hash, content_hash(bytes));
    assert!(
        document
            .diagnostics
            .iter()
            .all(|diagnostic| { diagnostic.code != "project-adapter-declaration-loss-fallback" })
    );
    let mut definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.syntax_kind == DEFINITION)
        .collect::<Vec<_>>();
    definitions.sort_by_key(|site| site.source.span().start_byte());
    assert_eq!(definitions.len(), 2);
    let iterable = document
        .entities
        .iter()
        .find(|entity| entity.canonical_name == "iterable")
        .unwrap();
    let contains = |parent, child| {
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(child)
                })
                .count(),
            1,
            "missing Contains from {parent:?} to {child:?}"
        );
    };
    let mut identities = Vec::new();
    let mut reads = Vec::new();
    for definition in definitions {
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("own method definition")
        };
        let method = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(method.kind, EntityKind::Method);
        assert_eq!(method.canonical_name, "<computed-method>");
        assert!(method.flags.contains(&EntityFlag::Synthetic));
        assert_eq!(method.display_name, "[Symbol.iterator]");
        assert_eq!(method.container, Some(ContainerRef::Entity(iterable.id)));
        assert_eq!(definition.evidence.source, method.evidence.source);
        contains(iterable.id, method.id);
        let parameter = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Parameter
                    && entity.canonical_name == "value"
                    && entity.container == Some(ContainerRef::Entity(method.id))
            })
            .unwrap();
        let iterator = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Variable
                    && entity.canonical_name == "iterator"
                    && entity.container == Some(ContainerRef::Entity(method.id))
            })
            .unwrap();
        let next = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Method
                    && entity.canonical_name == "next"
                    && entity.container == Some(ContainerRef::Entity(iterator.id))
            })
            .unwrap();
        contains(method.id, parameter.id);
        contains(method.id, iterator.id);
        contains(iterator.id, next.id);
        let explained = service
            .symbol_explain(receipt.generation, method.id, &deadline())
            .unwrap();
        assert!(explained.data.execution.is_complete());
        let signature = explained.data.signature.as_ref().unwrap();
        assert_eq!(signature.kind(), LexicalEvidenceKind::Signature);
        assert_eq!(signature.subject(), FactRef::Entity(method.id));
        assert_eq!(signature.text(), "(value: number)");
        assert!(!signature.is_truncated());
        signature.verify_source_bytes(b"(value: number)").unwrap();
        let full = method.evidence.source.as_ref().unwrap();
        assert!(
            document
                .skipped_regions
                .iter()
                .all(|gap| { gap.source != *full || gap.detail != "declaration-name-unavailable" })
        );
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.object == RelationEndpoint::Entity(method.id)
        }));
        reads.push((definition.source.clone(), b"[Symbol.iterator]".to_vec()));
        let start = usize::try_from(full.span().start_byte()).unwrap();
        let end = usize::try_from(full.span().end_byte()).unwrap();
        reads.push((full.clone(), bytes[start..end].to_vec()));
        identities.push((method.id, parameter.id, iterator.id, next.id));
    }
    assert_ne!(identities[0], identities[1]);
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            reads.iter().map(|row| row.0.clone()).collect(),
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert!(read.data.execution.is_complete());
    assert_eq!(read.data.chunks.len(), reads.len());
    for (chunk, (reference, expected)) in read.data.chunks.iter().zip(reads) {
        assert_eq!(chunk.reference, reference);
        assert_eq!(chunk.bytes, expected);
    }
    identities
}

#[test]
fn computed_method_bundles_match_structural_and_real_project_analysis() {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let project = Arc::new(SourceBackedComputedMethodProject {
        calls: AtomicUsize::new(0),
        producer_name: COMPUTED_METHOD_PRODUCER,
    });
    let mut service = FirstSliceService::new_with_storage(
        4,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(project.clone()),
    )
    .unwrap();
    let structural = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let expected = inspect(&service, &structural, SOURCE.as_bytes());
    assert_eq!(project.calls.load(Ordering::Relaxed), 0);
    let deep = service
        .index_repository_with_mode(root.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(project.calls.load(Ordering::Relaxed), 1);
    assert!(
        deep.diagnostics
            .iter()
            .all(|row| !row.code.ends_with("-fallback"))
    );
    assert_eq!(inspect(&service, &deep, SOURCE.as_bytes()), expected);
}

#[test]
fn computed_method_bundles_survive_noop_edits_and_durable_reopen_in_both_routes() {
    for mode in [FirstSliceIndexMode::Structural, FirstSliceIndexMode::Deep] {
        let root = durable_test_tempdir();
        let state = durable_test_tempdir();
        let paths =
            RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
        paths.prepare_owner().unwrap();
        let project = Arc::new(SourceBackedComputedMethodProject {
            calls: AtomicUsize::new(0),
            producer_name: COMPUTED_METHOD_PRODUCER,
        });
        let mut service = FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            project.clone(),
            &deadline(),
        )
        .unwrap();
        fs::write(root.path().join(PATH), SOURCE).unwrap();
        let first = service
            .index_repository_with_mode(root.path(), mode, &deadline())
            .unwrap();
        let expected = inspect(&service, &first, SOURCE.as_bytes());
        assert_eq!(
            service
                .index_repository_with_mode(root.path(), mode, &deadline())
                .unwrap()
                .generation,
            first.generation
        );
        let changed = format!(
            "{PREFIX}{}",
            SOURCE.replace("return iterator;", "/* body comment */ return iterator;")
        );
        fs::write(root.path().join(PATH), &changed).unwrap();
        let edited = service
            .index_repository_with_mode(root.path(), mode, &deadline())
            .unwrap();
        assert_eq!(inspect(&service, &edited, changed.as_bytes()), expected);
        fs::write(root.path().join(PATH), SOURCE).unwrap();
        let restored = service
            .index_repository_with_mode(root.path(), mode, &deadline())
            .unwrap();
        assert_eq!(inspect(&service, &restored, SOURCE.as_bytes()), expected);
        drop(service);
        let reopened = FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            project,
            &deadline(),
        )
        .unwrap();
        assert_eq!(
            reopened.active_generation_for(restored.repository),
            Some(restored.generation)
        );
        assert_eq!(inspect(&reopened, &restored, SOURCE.as_bytes()), expected);
    }
}
