//! Exercise actual Slang backend selection, shared work and private cache identity.
//! No cold recovery or scanner refusal may borrow a successful sibling's authority.

use super::*;
use rootlight_adapter_sdk::{
    AnalysisLimits, BatchThresholds, EncodingId, GenerationBoundSnapshot, LanguageId, StreamLimits,
};
use rootlight_ids::{GenerationId, derive_repository};
use rootlight_ir::IrLimits;
use rootlight_vfs::{RelativePath, RepositoryRoot};
use std::{
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tempfile::tempdir;

fn provider() -> TreeSitterProvider {
    TreeSitterProvider::new_deferred(
        RuntimeConfig::new(
            8 * 1024 * 1024,
            1_048_576,
            256,
            16,
            128,
            1,
            64 * 1024 * 1024,
            ParserSettings::new(256).unwrap(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn with_request<T>(
    provider: &TreeSitterProvider,
    text: &str,
    run: impl FnOnce(&ParseRequest<'_>, &NativeSourceView<'_>, &Cancellation) -> T,
) -> T {
    let directory = tempdir().unwrap();
    fs::write(directory.path().join("source.slang"), text.as_bytes()).unwrap();
    let repository = derive_repository(b"slang-native-source-contract").id();
    let root = RepositoryRoot::open(repository, directory.path()).unwrap();
    let snapshot = root
        .snapshot(
            &RelativePath::parse(Path::new("source.slang")).unwrap(),
            8 * 1024 * 1024,
        )
        .unwrap();
    let source = SourceRef::new(
        repository,
        GenerationId::from_bytes([17; 20]),
        SourceSpan::new(snapshot.file(), 0, text.len() as u64).unwrap(),
        snapshot.content_hash(),
        None,
    );
    let stream = StreamLimits::new(
        1024,
        65_536,
        64 * 1024 * 1024,
        1024,
        1024 * 1024,
        8 * 1024 * 1024,
        BatchThresholds::new(64, 1024 * 1024, 32, 16 * 1024).unwrap(),
    )
    .unwrap();
    let limits = AnalysisLimits::new(
        8 * 1024 * 1024,
        1_048_576,
        256,
        16,
        64 * 1024 * 1024,
        stream.clone(),
        stream,
        IrLimits::default(),
    )
    .unwrap();
    let request = ParseRequest::new(
        GenerationBoundSnapshot::new(&snapshot, &source).unwrap(),
        LanguageId::new("slang").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        &limits,
    )
    .unwrap();
    let cancel = Cancellation::new();
    let view = provider.native_source_view(&request, &cancel).unwrap();
    run(&request, &view, &cancel)
}

#[test]
fn cached_glsl_backend_is_source_policy_bound_and_edited_input_starts_fresh() {
    let provider = provider();
    let source = include_str!("../../tests/fixtures/slang/blur_0x6F8D57E9.frag.slang");
    let previous = with_request(&provider, source, |request, view, cancel| {
        let prepared = provider
            .prepare_tree(
                request,
                None,
                &[],
                provider.config.default_settings(),
                view,
                cancel,
                None,
            )
            .unwrap();
        assert_eq!(prepared.family, GrammarFamily::Slang);
        assert_eq!(prepared.identity.family, GrammarFamily::Glsl);
        assert_eq!(prepared.reuse_key.family(), GrammarFamily::Slang);
        assert_eq!(prepared.reuse_key.native_family(), GrammarFamily::Glsl);
        assert!(prepared.identity.slang_policy.is_some());
        provider
            .cache_insert(
                prepared.identity,
                request.source().bytes(),
                &prepared.tree,
                prepared.cache_nodes,
                cancel,
            )
            .unwrap()
            .unwrap()
    });
    with_request(&provider, source, |request, view, cancel| {
        let prepared = provider
            .prepare_tree(
                request,
                Some(&previous),
                &[],
                provider.config.default_settings(),
                view,
                cancel,
                None,
            )
            .unwrap();
        assert!(matches!(prepared.reuse_status, ReuseStatus::Reused { .. }));
        assert_eq!(prepared.reuse_key.family(), GrammarFamily::Slang);
        assert_eq!(prepared.reuse_key.native_family(), GrammarFamily::Glsl);
        let mut forged = provider
            .resolve_previous(Some(&previous), cancel)
            .unwrap()
            .unwrap();
        forged.identity.slang_policy = None;
        assert!(matches!(
            prepare_reuse(
                Some(&forged),
                &prepared.identity,
                request.source().bytes(),
                &[],
                usize::MAX,
                cancel
            )
            .unwrap(),
            (
                None,
                ReuseStatus::Invalidated(ReuseInvalidation::FrontendRoute)
            )
        ));
    });
    let edited = format!("{source}\n");
    with_request(&provider, &edited, |request, view, cancel| {
        let edit = SourceEdit::new(source.len(), source.len(), "\n").unwrap();
        let prepared = provider
            .prepare_tree(
                request,
                Some(&previous),
                &[edit],
                provider.config.default_settings(),
                view,
                cancel,
                None,
            )
            .unwrap();
        assert!(matches!(
            prepared.reuse_status,
            ReuseStatus::Invalidated(ReuseInvalidation::FrontendRoute)
        ));
        assert_eq!(prepared.reuse_key.family(), GrammarFamily::Slang);
        assert_eq!(prepared.reuse_key.native_family(), GrammarFamily::Glsl);
    });
}

#[test]
fn scanner_failure_is_returned_before_any_glsl_retry() {
    let provider = provider();
    let starts = Arc::new(AtomicUsize::new(0));
    {
        let observed = Arc::clone(&starts);
        let mut lease = provider.pool.acquire(&Cancellation::new()).unwrap();
        lease
            .parser_mut()
            .unwrap()
            .set_logger(Some(Box::new(move |kind, text| {
                if kind == tree_sitter::LogType::Parse && text.starts_with("new_parse") {
                    observed.fetch_add(1, Ordering::Relaxed);
                }
            })));
    }
    let source = "float choose(float x) { const char* text = R\"abcdefghijklmnopq(value)abcdefghijklmnopq\"; return x; }\n";
    with_request(&provider, source, |request, view, cancel| {
        let result = provider.parse_native_tree_with_input(
            request,
            &language_for(GrammarFamily::Slang),
            None,
            provider.config.default_settings(),
            view,
            None,
            None,
            0,
            cancel,
            None,
        );
        assert!(
            matches!(result, Err(AdapterError::ProviderFailed { code }) if code.as_str() == "slang-scanner-delimiter-unavailable")
        );
    });
    assert_eq!(starts.load(Ordering::Relaxed), 1);
    assert_eq!(provider.stats().checked_out_parsers, 0);
    assert_eq!(provider.stats().cache.entries, 0);
}

#[test]
fn preferred_recovery_and_compatibility_retry_share_exact_native_credit() {
    let provider = provider();
    let source = include_str!("../../tests/fixtures/slang/blur_0x6F8D57E9.frag.slang");
    with_request(&provider, source, |request, view, cancel| {
        let maximum = ParseWorkLimit::from_syntax_limits(
            request.limits().max_syntax_nodes(),
            request.limits().max_syntax_depth(),
        )
        .max_total_progress_checks;
        let mut measured = NativeParseContext {
            expression_envelope: None,
            range_origin: (0, Point::new(0, 0)),
            remaining_progress_checks: maximum,
        };
        let first = provider
            .parse_native_tree_once(
                request,
                &language_for(GrammarFamily::Slang),
                None,
                provider.config.default_settings(),
                view,
                Some(&mut measured),
                None,
                cancel,
                None,
            )
            .unwrap();
        assert!(first.root_node().has_error());
        drop(first);
        let used = maximum - measured.remaining_progress_checks;
        assert!(used > 0);
        let mut bounded = NativeParseContext {
            expression_envelope: None,
            range_origin: (0, Point::new(0, 0)),
            remaining_progress_checks: used,
        };
        let result = provider.parse_native_tree_with_input(
            request,
            &language_for(GrammarFamily::Slang),
            None,
            provider.config.default_settings(),
            view,
            Some(&mut bounded),
            None,
            0,
            cancel,
            None,
        );
        assert!(
            matches!(result, Err(AdapterError::ProviderFailed { code }) if matches!(code.as_str(), "syntax-node-parse-work-limit" | "syntax-depth-parse-work-limit"))
        );
        assert_eq!(bounded.remaining_progress_checks, 0);
    });
}
