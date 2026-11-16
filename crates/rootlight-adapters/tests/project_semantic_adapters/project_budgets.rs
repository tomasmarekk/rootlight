//! Negotiated project budgets admit source facts across the whole request.
//! Real parser fixtures distinguish cumulative output refusal from parser limits
//! and verify that failed transactions cannot affect a later successful result.

use super::*;
use rootlight_adapter_sdk::{ProjectAnalysisOutput, ResourceKind, SinkError};
use rootlight_ids::SymbolId;
use rootlight_ir::{ContainerRef, EvidenceKind, NormalizedIrDocument, RelationEndpoint};

const FILES: usize = 8;
const LOCAL_CALLS: usize = 20;

fn assert_written_site(
    document: &NormalizedIrDocument,
    fixture: &ProjectFixture,
    file_index: usize,
    start: usize,
    name: &str,
    role: OccurrenceRole,
    target: SymbolId,
) {
    let written = span(
        fixture.snapshots[file_index].file(),
        start,
        start + name.len(),
    );
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.role == role && site.source.span() == written)
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 1, "one exact {role:?} {name} at {written:?}");
    assert_eq!(
        sites[0].target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    assert_eq!(
        sites[0].source.content_hash(),
        fixture.sources[file_index].content_hash()
    );
    assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
}

fn assert_multifile_calls_fit_negotiated_budget(language: SemanticProjectLanguage) {
    let extension = if language == SemanticProjectLanguage::JavaScript {
        "js"
    } else {
        "ts"
    };
    let mut paths = Vec::new();
    let mut sources = Vec::new();
    let mut expected = Vec::new();
    for index in 0..FILES {
        let previous = (index + FILES - 1) % FILES;
        paths.push(format!("src/file{index}.{extension}"));
        let mut source = format!(
            "import {{ target{previous} }} from './file{previous}';\nexport function target{index}(value) {{}}\nexport function run{index}() {{\n"
        );
        let local = format!("target{index}");
        for _ in 0..LOCAL_CALLS {
            let start = source.len() + 2;
            source.push_str(&format!("  {local}({local});\n"));
            expected.push((index, start, local.clone(), OccurrenceRole::CallSite));
            expected.push((
                index,
                start + local.len() + 1,
                local.clone(),
                OccurrenceRole::Reference,
            ));
        }
        let imported = format!("target{previous}");
        let start = source.len() + 2;
        expected.push((index, start, imported.clone(), OccurrenceRole::CallSite));
        expected.push((
            index,
            start + imported.len() + 1,
            imported.clone(),
            OccurrenceRole::Reference,
        ));
        source.push_str(&format!("  {imported}({imported});\n}}\n"));
        sources.push(source);
    }
    assert!(expected.len() > 256);
    let fixture = ProjectFixture::new_owned(paths, sources.clone(), language);
    let output =
        analyze_with_real_parser_limits(&fixture, &real_parser_limits_with_project_files(FILES));
    let document = output.document();
    let mut functions = BTreeMap::new();
    for (index, source) in sources.iter().enumerate() {
        for name in [format!("target{index}"), format!("run{index}")] {
            let entities = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Function && entity.canonical_name == name
                })
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1, "one authored Function {name}");
            let start = source.find(&format!("function {name}")).unwrap() + "function ".len();
            assert_written_site(
                document,
                &fixture,
                index,
                start,
                &name,
                OccurrenceRole::Definition,
                entities[0].id,
            );
            functions.insert(name, entities[0].id);
        }
    }
    for (file, start, name, role) in expected {
        assert_written_site(
            document,
            &fixture,
            file,
            start,
            &name,
            role,
            functions[&name],
        );
    }
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite)
            .count(),
        FILES * (LOCAL_CALLS + 1)
    );
    assert_eq!(document.occurrences.iter().filter(|site| site.role == OccurrenceRole::Definition && matches!(site.target, OccurrenceTarget::Resolved { symbol } if functions.values().any(|expected| *expected == symbol))).count(), FILES * 2);
    for (index, snapshot) in fixture.snapshots.iter().enumerate() {
        let previous = (index + FILES - 1) % FILES;
        let file = document
            .files
            .iter()
            .find(|file| file.id == snapshot.file())
            .unwrap();
        let target_file = document
            .files
            .iter()
            .find(|file| file.id == fixture.snapshots[previous].file())
            .unwrap();
        let modules = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module
                    && entity.container == Some(ContainerRef::File(target_file.id))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            modules.len(),
            1,
            "one current imported Module in file{previous}"
        );
        assert_eq!(
            modules[0].evidence.source.as_ref(),
            Some(&fixture.sources[previous])
        );
        assert_eq!(modules[0].provenance, target_file.provenance);
        let imports = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Imports
                    && edge.subject == RelationEndpoint::File(file.id)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            imports.len(),
            1,
            "one authored import relation in file{index}"
        );
        let edge = imports[0];
        assert_eq!(edge.object, RelationEndpoint::Entity(modules[0].id));
        assert_eq!(edge.repository, fixture.sources[index].repository());
        assert_eq!(edge.generation, fixture.sources[index].generation());
        assert_eq!(edge.provenance, file.provenance);
        assert_eq!(edge.evidence_kind, EvidenceKind::Derived);
        let import_end = sources[index].find('\n').unwrap();
        let written = SourceRef::new(
            fixture.sources[index].repository(),
            fixture.sources[index].generation(),
            span(snapshot.file(), 0, import_end),
            fixture.sources[index].content_hash(),
            None,
        );
        assert_eq!(edge.evidence.source.as_ref(), Some(&written));
        let provenance = document
            .provenance
            .iter()
            .find(|provenance| provenance.id == edge.provenance)
            .unwrap();
        assert_eq!(provenance.producer_kind, ProducerKind::Derivation);
        assert_eq!(provenance.tier, AnalysisTier::TierB);
        assert_eq!(provenance.build_context, fixture.build_context);
        assert_eq!(
            provenance.input_sources,
            vec![fixture.sources[index].clone()]
        );
    }
    assert!(
        !document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC)
    );
    let usage = output.report().work().resources().stream();
    assert!(usage.batches() > 1, "fixture spans real output batches");
    assert!(
        usage.batches() < usage.records(),
        "record admission does not consume one transport batch per record"
    );
}

#[test]
fn javascript_project_retains_all_calls_beyond_optional_fact_threshold() {
    assert_multifile_calls_fit_negotiated_budget(SemanticProjectLanguage::JavaScript);
}

#[test]
fn typescript_project_retains_all_calls_beyond_optional_fact_threshold() {
    assert_multifile_calls_fit_negotiated_budget(SemanticProjectLanguage::TypeScript);
}

fn project_limits(ir: IrLimits, max_output_bytes: usize) -> AnalysisLimits {
    let base = real_parser_limits();
    let batch = BatchThresholds::new(256, max_output_bytes, 128, 128 * 1024).unwrap();
    let output = StreamLimits::new(
        256,
        16 * 1024,
        max_output_bytes,
        1024,
        1024 * 1024,
        4 * 1024 * 1024,
        batch,
    )
    .unwrap();
    AnalysisLimits::new(
        base.max_source_bytes(),
        base.max_syntax_nodes(),
        base.max_syntax_depth(),
        base.max_embedded_ranges(),
        base.max_reported_memory_bytes(),
        base.syntax_stream().clone(),
        output,
        ir,
    )
    .unwrap()
    .with_project_limits(base.project().unwrap())
}

fn budget_fixture() -> ProjectFixture {
    ProjectFixture::new(
        ["src/dependency.ts", "src/main.ts"],
        [
            "export function target() {}\n",
            "import { target } from './dependency';\nexport function run() { target(); }\n",
        ],
        SemanticProjectLanguage::TypeScript,
    )
}

fn execute(
    analyzer: &SemanticProjectAnalyzer,
    fixture: &ProjectFixture,
    limits: &AnalysisLimits,
    cancellation: &Cancellation,
) -> Result<ProjectAnalysisOutput, AdapterError> {
    execute_project_analysis(
        analyzer,
        &fixture.request(limits, AnalysisTier::TierB),
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        cancellation,
    )
}

fn real_project_analyzer(fixture: &ProjectFixture) -> SemanticProjectAnalyzer {
    SemanticProjectAnalyzer::new(
        fixture.language,
        Arc::new(real_parser()),
        producer_identity(),
        content_hash(b"real-parser-binary"),
        fixture.build_context,
    )
    .unwrap()
}

#[test]
fn project_output_and_detailed_quotas_fail_as_typed_transactions() {
    let fixture = budget_fixture();
    let analyzer = real_project_analyzer(&fixture);
    let generous = project_limits(IrLimits::default(), 4 * 1024 * 1024);
    let baseline = execute(&analyzer, &fixture, &generous, &deadline()).unwrap();
    let mut nested = IrLimits::default();
    nested.max_total_nested_items = 1;
    let mut strings = IrLimits::default();
    strings.max_total_string_bytes = 1;
    let mut extensions = IrLimits::default();
    extensions.max_total_extension_bytes = 1;
    for (limits, expected) in [
        (
            project_limits(IrLimits::default(), 1),
            ResourceKind::OutputBytes,
        ),
        (
            project_limits(nested, 4 * 1024 * 1024),
            ResourceKind::NestedItems,
        ),
        (
            project_limits(strings, 4 * 1024 * 1024),
            ResourceKind::StringBytes,
        ),
        (
            project_limits(extensions, 4 * 1024 * 1024),
            ResourceKind::ExtensionBytes,
        ),
    ] {
        let error = execute(&analyzer, &fixture, &limits, &deadline())
            .expect_err("a refused transaction publishes no output");
        assert!(
            matches!(error, AdapterError::Sink(SinkError::StreamLimit { resource, observed, limit }) if resource == expected && observed > limit),
            "{expected:?}: {error:?}"
        );
    }
    let restored = execute(&analyzer, &fixture, &generous, &deadline()).unwrap();
    assert_eq!(
        restored.document(),
        baseline.document(),
        "refused transactions do not affect later committed facts"
    );
}

#[test]
fn cancelled_project_transaction_leaves_following_analysis_unchanged() {
    let fixture = budget_fixture();
    let analyzer = real_project_analyzer(&fixture);
    let limits = project_limits(IrLimits::default(), 4 * 1024 * 1024);
    let baseline = execute(&analyzer, &fixture, &limits, &deadline()).unwrap();
    let cancelled = deadline();
    cancelled.cancel(CancellationReason::ClientRequest);
    assert_eq!(
        execute(&analyzer, &fixture, &limits, &cancelled).unwrap_err(),
        AdapterError::Cancelled {
            reason: CancellationReason::ClientRequest
        }
    );
    let restored = execute(&analyzer, &fixture, &limits, &deadline()).unwrap();
    assert_eq!(restored.document(), baseline.document());
}

fn project_packing_limits(max_batches: usize, batch_records: usize) -> AnalysisLimits {
    let base = project_limits(IrLimits::default(), 4 * 1024 * 1024);
    let stream = base.ir_stream();
    let batch = stream.batch();
    let output = StreamLimits::new(
        max_batches,
        stream.max_records(),
        stream.max_output_bytes(),
        stream.max_diagnostics(),
        stream.max_diagnostic_bytes(),
        stream.max_string_bytes(),
        BatchThresholds::new(
            batch_records,
            batch.max_output_bytes(),
            batch.max_diagnostics(),
            batch.max_diagnostic_bytes(),
        )
        .unwrap(),
    )
    .unwrap();
    AnalysisLimits::new(
        base.max_source_bytes(),
        base.max_syntax_nodes(),
        base.max_syntax_depth(),
        base.max_embedded_ranges(),
        base.max_reported_memory_bytes(),
        base.syntax_stream().clone(),
        output,
        base.ir().clone(),
    )
    .unwrap()
    .with_project_limits(base.project().unwrap())
}

#[test]
fn project_real_batch_count_refuses_a_second_required_batch() {
    let fixture = budget_fixture();
    let analyzer = real_project_analyzer(&fixture);
    let limits = project_packing_limits(1, 1);
    let error = execute(&analyzer, &fixture, &limits, &deadline()).unwrap_err();
    assert_eq!(
        error,
        AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::Batches,
            observed: 2,
            limit: 1,
        })
    );
}

#[test]
fn project_many_records_fit_one_negotiated_batch() {
    let fixture = budget_fixture();
    let analyzer = real_project_analyzer(&fixture);
    let limits = project_packing_limits(1, 16 * 1024);
    let output = execute(&analyzer, &fixture, &limits, &deadline()).unwrap();
    let usage = output.report().work().resources().stream();
    assert!(usage.records() > 1);
    assert_eq!(usage.batches(), 1);
    let baseline = execute(
        &analyzer,
        &fixture,
        &project_limits(IrLimits::default(), 4 * 1024 * 1024),
        &deadline(),
    )
    .unwrap();
    assert_eq!(output.document(), baseline.document());
}

#[test]
fn project_aggregate_syntax_nodes_refuse_individually_admitted_inputs() {
    let fixture = budget_fixture();
    let analyzer = real_project_analyzer(&fixture);
    let generous = project_limits(IrLimits::default(), 4 * 1024 * 1024);
    let baseline = execute(&analyzer, &fixture, &generous, &deadline()).unwrap();
    let total = baseline.report().work().resources().syntax_nodes();
    let maximum = total.checked_sub(1).unwrap();
    let limits = AnalysisLimits::new(
        generous.max_source_bytes(),
        maximum,
        generous.max_syntax_depth(),
        generous.max_embedded_ranges(),
        generous.max_reported_memory_bytes(),
        generous.syntax_stream().clone(),
        generous.ir_stream().clone(),
        generous.ir().clone(),
    )
    .unwrap()
    .with_project_limits(generous.project().unwrap());
    let parser = real_parser();
    let mut observed = 0;
    for (snapshot, source) in fixture.snapshots.iter().zip(&fixture.sources) {
        let request = ParseRequest::new(
            GenerationBoundSnapshot::new(snapshot, source).unwrap(),
            LanguageId::new(fixture.language.as_str()).unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            &limits,
        )
        .unwrap();
        let output = rootlight_adapter_sdk::execute_parse(
            &parser,
            &request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("each complete input fits the same syntax-node allowance");
        let nodes = output.report().resources().syntax_nodes();
        assert!(nodes < maximum);
        observed += nodes;
    }
    assert_eq!(observed, total);
    assert_eq!(
        execute(&analyzer, &fixture, &limits, &deadline()).unwrap_err(),
        AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::SyntaxNodes,
            observed: total,
            limit: maximum,
        })
    );
    let restored = execute(&analyzer, &fixture, &generous, &deadline()).unwrap();
    assert_eq!(restored.document(), baseline.document());
}
