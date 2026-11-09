//! Public SDK observations for the native frames inside Markdown examples.
//! The small target retains parser facts independently of the full IR matrix,
//! so frame ownership failures can be diagnosed without rebuilding that matrix.

use rootlight_adapter_sdk::{
    AnalysisLimits, AnalysisRequest, BatchThresholds, EncodingId, GenerationBoundSnapshot,
    LanguageId, MemoryAdmissionPolicy, ParseRequest, StreamLimits, SyntaxFactKind,
    execute_analysis, execute_parse,
};
use rootlight_adapter_treesitter::{
    ParserSettings, RuntimeConfig, TreeSitterAnalyzer, TreeSitterProvider,
};
use rootlight_cancel::Cancellation;
use rootlight_ids::content_hash;
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, EntityKind, ExtensionSupport, IrLimits, OccurrenceRole,
    OccurrenceTarget, ProducerIdentity, RelationEndpoint, RelationPredicate, SourceRef, SourceSpan,
    validate_ir_document,
};
use rootlight_vfs::{RelativePath, RepositoryRoot};
use serde_json::json;
use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::tempdir_in;

#[test]
fn nushell_markdown_keeps_native_body_frame_facts() {
    const BODY: &str = "def \"complete task\" [] { [] }\ndef \"launch task\" [ticket: string@\"complete task\"] { do {|other| print $ticket } }\n";
    const MAX_SOURCE: usize = 1024 * 1024;
    const MAX_NODES: usize = 100_000;
    let text = format!("# Example\n\n~~~~~~~~nu\n{BODY}\n~~~~~~~~\n");
    let temporary = tempdir_in(std::env::current_dir().unwrap()).unwrap();
    fs::write(temporary.path().join("example.md"), text.as_bytes()).unwrap();
    let relative = RelativePath::parse(Path::new("example.md")).unwrap();
    let repository_id = "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v".parse().unwrap();
    let repository = RepositoryRoot::open(repository_id, temporary.path()).unwrap();
    let snapshot = repository
        .snapshot(&relative, u64::try_from(MAX_SOURCE).unwrap())
        .unwrap();
    let source = SourceRef::new(
        repository_id,
        "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by"
            .parse()
            .unwrap(),
        SourceSpan::new(
            snapshot.file(),
            0,
            u64::try_from(snapshot.content().len()).unwrap(),
        )
        .unwrap(),
        snapshot.content_hash(),
        None,
    );
    let batch = BatchThresholds::new(128, 256 * 1024, 8, 4096).unwrap();
    let stream =
        StreamLimits::new(64, 4096, 4 * 1024 * 1024, 64, 64 * 1024, 128 * 1024, batch).unwrap();
    let limits = AnalysisLimits::new(
        MAX_SOURCE,
        MAX_NODES,
        256,
        16,
        8 * 1024 * 1024,
        stream.clone(),
        stream,
        IrLimits::default(),
    )
    .unwrap();
    let config = RuntimeConfig::new(
        MAX_SOURCE,
        MAX_NODES,
        256,
        16,
        64,
        1,
        8 * 1024 * 1024,
        ParserSettings::new(1024).unwrap(),
    )
    .unwrap();
    let provider = Arc::new(TreeSitterProvider::new(config).unwrap());
    let request = ParseRequest::new(
        GenerationBoundSnapshot::new(&snapshot, &source).unwrap(),
        LanguageId::new("markdown").unwrap(),
        EncodingId::new("utf-8").unwrap(),
        Vec::new(),
        &limits,
    )
    .unwrap();
    let cancellation =
        Cancellation::with_deadline(Instant::now().checked_add(Duration::from_secs(60)).unwrap());
    let parsed = execute_parse(
        provider.as_ref(),
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    println!(
        "\n{}",
        json!({
            "schema":"rootlight.markdown-frame-observation/1",
            "source_bytes":text.len(),
            "source_hash":format!("{:?}",source.content_hash()),
            "body_start":text.find(BODY).unwrap(),
            "body_bytes":BODY.len(),
            "coverage":format!("{:?}",parsed.report().coverage().status()),
        })
    );
    for fact in parsed.facts() {
        println!(
            "{}",
            json!({
                "fact":fact.local_id(),
                "kind":format!("{:?}",fact.kind()),
                "label":fact.syntax_kind().as_str(),
                "start":fact.span().start_byte(),
                "end":fact.span().end_byte(),
                "parent":fact.parent(),
                "depth":fact.depth(),
            })
        );
    }
    for diagnostic in parsed.diagnostics() {
        println!(
            "{}",
            json!({
                "diagnostic":diagnostic.code().as_str(),
                "coverage_effect":format!("{:?}",diagnostic.coverage_effect()),
                "source":diagnostic.source().map(|source|json!({
                    "start":source.span().start_byte(),"end":source.span().end_byte(),
                })),
            })
        );
    }
    assert!(parsed.facts().iter().any(|fact| {
        fact.kind() == SyntaxFactKind::Module && fact.syntax_kind().as_str() == "nu.file.module"
    }));
    let definitions: Vec<_> = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str().starts_with("nu.")
                && fact.syntax_kind().as_str().ends_with(".definition")
        })
        .collect();
    assert_eq!(definitions.len(), 3);
    let module = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Module && fact.syntax_kind().as_str() == "nu.file.module"
        })
        .unwrap();
    let function_continuations: Vec<_> = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == "markdown.continuation.signature"
                && fact.span().start_byte() == fact.span().end_byte()
                && fact
                    .parent()
                    .and_then(|id| parsed.facts().iter().find(|owner| owner.local_id() == id))
                    .is_some_and(|owner| {
                        owner.kind() == SyntaxFactKind::Scope
                            && owner.syntax_kind().as_str() == "nu.scope.scope"
                            && owner.span() != module.span()
                    })
        })
        .collect();
    assert_eq!(function_continuations.len(), 2);
    for continuation in function_continuations {
        let scope = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == continuation.parent())
            .unwrap();
        let declaration = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == scope.parent())
            .unwrap();
        assert_eq!(declaration.kind(), SyntaxFactKind::Declaration);
        assert_eq!(
            declaration.syntax_kind().as_str(),
            "nu.function.declaration"
        );
        assert_eq!(scope.span(), declaration.span());
        assert_eq!(
            continuation.span().start_byte(),
            declaration.span().start_byte()
        );
        assert_eq!(continuation.depth(), scope.depth() + 1);
        assert!(scope.span().start_byte() >= module.span().start_byte());
        assert!(scope.span().end_byte() <= module.span().end_byte());
    }
    let analyzer = TreeSitterAnalyzer::new(
        provider.clone(),
        ProducerIdentity::new(
            "rootlight-markdown-frames",
            "1.0",
            content_hash(b"markdown-frame-config"),
        )
        .unwrap(),
        LanguageId::new("markdown").unwrap(),
        "tree-sitter-md-0.5.3",
        content_hash(b"markdown-frame-binary"),
    )
    .unwrap();
    let analysis = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&snapshot, &source).unwrap(),
        LanguageId::new("markdown").unwrap(),
        EncodingId::new("utf-8").unwrap(),
        Vec::new(),
        AnalysisTier::TierD,
        BuildContextIdentity::new(content_hash(b"markdown-frame-build")),
        &limits,
    )
    .unwrap()
    .with_generated_status(false);
    let output = execute_analysis(
        &analyzer,
        &analysis,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancellation,
    )
    .unwrap();
    let document = output.document();
    validate_ir_document(document, limits.ir(), &ExtensionSupport::default()).unwrap();
    let mut launch = None;
    let mut parameter = None;
    for fact in definitions {
        let name = &text[usize::try_from(fact.span().start_byte()).unwrap()
            ..usize::try_from(fact.span().end_byte()).unwrap()];
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition && site.source.span() == fact.span()
            })
            .collect();
        assert_eq!(sites.len(), 1, "written Nu name {name} survives lowering");
        let site = sites[0];
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("a written name has a definition")
        };
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(entity.language, "nu");
        assert_eq!(entity.canonical_name, name);
        assert_eq!(
            entity.kind,
            if name == "ticket" {
                EntityKind::Parameter
            } else {
                EntityKind::Function
            }
        );
        assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
        for reference in [entity.evidence.source.as_ref().unwrap(), &site.source] {
            assert_eq!(reference.repository(), source.repository());
            assert_eq!(reference.generation(), source.generation());
            assert_eq!(reference.content_hash(), source.content_hash());
            assert_eq!(reference.span().file(), source.span().file());
        }
        match name {
            "launch task" => launch = Some(symbol),
            "ticket" => parameter = Some(symbol),
            _ => {}
        }
        println!(
            "{}",
            json!({"ir_definition":name,"start":site.source.span().start_byte(),"end":site.source.span().end_byte()})
        );
    }
    assert!(document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Contains
            && edge.subject == RelationEndpoint::Entity(launch.unwrap())
            && edge.object == RelationEndpoint::Entity(parameter.unwrap())
    }));
}
