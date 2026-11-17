//! Retained reads must distinguish unfinished history recovery from retirement.
//! Real durable predecessors exercise the daemon admission boundary without a watcher.

use super::*;
use rootlight_daemon_core::JournalActor;
use rootlight_operations::OperationJournal;
use rootlight_runtime::RuntimePaths;
use std::fs;
use tempfile::TempDir;

fn temporary_root() -> TempDir {
    #[cfg(target_os = "macos")]
    {
        tempfile::Builder::new()
            .prefix("rl-retained-recovery-")
            .tempdir_in("/private/tmp")
            .unwrap()
    }
    #[cfg(not(target_os = "macos"))]
    {
        TempDir::new().unwrap()
    }
}

fn selector(generation: GenerationId) -> daemon::GenerationSelector {
    daemon::GenerationSelector {
        selector: Some(daemon::generation_selector::Selector::Generation(
            generation_to_wire(generation),
        )),
    }
}

fn status(repository: RepositoryId, generation: GenerationId) -> FirstSliceIpcRequest {
    FirstSliceIpcRequest::RepositoryStatus(daemon::RepositoryStatusRequest {
        repository: Some(repository_to_wire(repository)),
        generation: Some(selector(generation)),
        require_freshness: "none".to_owned(),
        coverage_detail: "summary".to_owned(),
        ..Default::default()
    })
}

fn pinned_reads(source: &SourceRef) -> [FirstSliceIpcRequest; 3] {
    [
        status(source.repository(), source.generation()),
        FirstSliceIpcRequest::CodeLocate(daemon::CodeLocateRequest {
            schema_version: Some(schema_version()),
            repository: Some(repository_to_wire(source.repository())),
            generation: Some(selector(source.generation())),
            query: "history_value".to_owned(),
            mode: daemon::FirstSliceLocateMode::FirstSliceLocateExact as i32,
            maximum_results: 10,
            ..Default::default()
        }),
        FirstSliceIpcRequest::CodeOccurrences(daemon::CodeOccurrencesRequest {
            schema_version: Some(schema_version()),
            source: Some(source_ref_to_wire(source)),
            roles: None,
        }),
    ]
}

fn history(
    repository: RepositoryId,
    base: GenerationId,
    head: GenerationId,
) -> FirstSliceIpcRequest {
    let revision = |generation| daemon::FirstSliceRevisionSelector {
        selector: Some(daemon::first_slice_revision_selector::Selector::Generation(
            generation_to_wire(generation),
        )),
    };
    FirstSliceIpcRequest::HistoryCompare(daemon::HistoryCompareRequest {
        repository: Some(repository_to_wire(repository)),
        base: Some(revision(base)),
        head: Some(revision(head)),
        max_results: Some(10),
        ..Default::default()
    })
}

#[test]
fn retained_history_reads_wait_only_for_missing_selected_generations() {
    let fixture = temporary_root();
    let foreign_root = temporary_root();
    let state = temporary_root();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(60));
    let old_text = "pub fn history_value() -> u8 { 1 }\n";
    fs::write(fixture.path().join("lib.rs"), old_text).unwrap();
    fs::write(
        foreign_root.path().join("lib.rs"),
        "pub fn other_value() -> u8 { 3 }\n",
    )
    .unwrap();
    let mut service = FirstSliceService::new_durable(3, paths.state_dir(), &cancellation).unwrap();
    let old = service
        .index_rust_fixture(fixture.path(), &cancellation)
        .unwrap();
    let old_source = service
        .code_locate(
            old.generation,
            "history_value".to_owned(),
            LocateMode::Exact,
            10,
            0,
            &cancellation,
        )
        .unwrap()
        .data
        .hits
        .into_iter()
        .find(|hit| hit.symbol.is_some())
        .unwrap()
        .source
        .unwrap();
    // Locate returns the declaration; occurrence reads select its exact name field.
    let name_start = u64::try_from(old_text.find("history_value").unwrap()).unwrap();
    let old_source = SourceRef::new(
        old_source.repository(),
        old_source.generation(),
        SourceSpan::new(old_source.span().file(), name_start, name_start + 13).unwrap(),
        old_source.content_hash(),
        None,
    );
    fs::write(
        fixture.path().join("lib.rs"),
        "pub fn history_value() -> u8 { 2 }\n",
    )
    .unwrap();
    let active = service
        .index_rust_fixture(fixture.path(), &cancellation)
        .unwrap();
    let foreign = service
        .index_rust_fixture(foreign_root.path(), &cancellation)
        .unwrap();
    assert_ne!(old.generation, active.generation);
    assert_eq!(old.repository, active.repository);
    drop(service);

    let (mut service, restore) =
        FirstSliceService::open_durable_deferred(3, paths.state_dir()).unwrap();
    for repository in [active.repository, foreign.repository] {
        let restored = restore
            .restore_active_repository(repository, &cancellation)
            .unwrap();
        let prepared = restored.prepare_active_installation(&cancellation).unwrap();
        service
            .install_prepared_progressive_deferred_restore(prepared, &cancellation)
            .unwrap();
    }
    assert!(matches!(
        service.resolve_generation(old.repository, Some(old.generation)),
        Err(FirstSliceError::GenerationNotFound)
    ));
    let journal = Arc::new(OperationJournal::open_in_memory().unwrap());
    let operation = OperationId::from_bytes([112; 16]);
    journal
        .submit(
            OperationSubmission::new(
                operation,
                OperationKind::Recovery,
                PlanHash::from_bytes([112; 32]),
                ClientInstanceId::SYSTEM,
                true,
                None,
                None,
            )
            .unwrap()
            .with_repository_context(
                RepositoryOperationSubmission::new(
                    active.repository,
                    Some(active.generation),
                    1,
                    0,
                    RepositoryOperationMode::Structural,
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    journal.start_execution(operation).unwrap();
    journal
        .update_progress(operation, Progress::new(1, 2).unwrap())
        .unwrap();
    let actor = JournalActor::start(Arc::clone(&journal), 4, 4).unwrap();
    let handle = actor.handle();
    let metadata = Mutex::new(OperationMetadataSet::new(4));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (refinement, _receiver) = mpsc::sync_channel(1);
    let lanes = FirstSliceServiceLanes {
        service: Arc::new(RwLock::new(service)),
        index_serialization: Arc::new(Mutex::new(())),
        semantic_refinements: Arc::new(Mutex::new(BTreeMap::new())),
        graph_projections: Arc::new(Mutex::new(GraphProjectionRegistry::new())),
        refinement,
        recovery_ready: Arc::new(AtomicBool::new(true)),
        recovery_complete: Arc::new(AtomicBool::new(false)),
        recovery_admission_ready: Arc::new(AtomicBool::new(true)),
        recovering_repositories: Arc::new(RwLock::new(BTreeMap::from([(
            active.repository,
            RepositoryRecoveryState {
                generation: active.generation,
                operation: Some(operation),
                phase: RepositoryRecoveryPhase::RetainedHistory,
                current: true,
            },
        )]))),
        recovery_demand: Arc::new(Mutex::new(RecoveryDemandQueue::default())),
        support_state: None,
    };
    let resources = ServiceRequestResources {
        journal: &handle,
        metadata: &metadata,
        runtime: &runtime,
        catalog_epoch: Instant::now(),
        publication_hook: None,
    };
    let execute = |request| {
        let deadline = Instant::now() + Duration::from_secs(10);
        let context = FirstSliceIpcContext {
            client_instance_id: ClientInstanceId::from_bytes([113; 16]),
            selected_protocol_minor: PROTOCOL_MINOR,
            cancellation: Cancellation::with_deadline(deadline),
            deadline: Some(deadline),
            effective_budget: None,
            index_admission: None,
        };
        execute_service_request(&lanes, resources, request, context, &mut None)
    };
    let selected = execute(status(active.repository, active.generation)).unwrap();
    assert!(
        matches!(selected, FirstSliceIpcResponse::RepositoryStatus(response) if response.publication_state == "published")
    );
    let mut active_selector = status(active.repository, active.generation);
    if let FirstSliceIpcRequest::RepositoryStatus(request) = &mut active_selector {
        request.generation = Some(daemon::GenerationSelector {
            selector: Some(daemon::generation_selector::Selector::Active(true)),
        });
    }
    assert!(
        matches!(execute(active_selector).unwrap(), FirstSliceIpcResponse::RepositoryStatus(response) if parse_generation(response.resolved_generation.as_ref()).unwrap() == active.generation)
    );
    assert!(
        matches!(execute(status(foreign.repository, foreign.generation)).unwrap(), FirstSliceIpcResponse::RepositoryStatus(response) if response.publication_state == "published" && parse_generation(response.resolved_generation.as_ref()).unwrap() == foreign.generation)
    );
    let readable = execute(FirstSliceIpcRequest::SourceRead(
        daemon::SourceReadRequest {
            schema_version: Some(schema_version()),
            repository: Some(repository_to_wire(old.repository)),
            generation: Some(selector(old.generation)),
            references: vec![source_ref_to_wire(&old_source)],
            encoding: daemon::SourceReadEncoding::Bytes as i32,
            ..Default::default()
        },
    ))
    .expect("verified source bytes remain readable before indexed history");
    assert!(matches!(readable, FirstSliceIpcResponse::SourceRead(_)));

    for request in pinned_reads(&old_source) {
        let error = execute(request).expect_err("missing retained history is not retirement");
        assert_eq!(error.code(), ErrorCode::Busy);
        assert_eq!(error.repository(), Some(old.repository));
        assert_eq!(error.generation(), Some(old.generation));
        assert_eq!(error.operation(), Some(operation));
        assert!(error.retryable());
        assert_eq!(
            error.retry_after_ms(),
            Some(u64::from(RECOVERY_RETRY_RETAINED_MS))
        );
        for (key, value) in [
            (
                "recovery_stage",
                PublicValue::Label(static_safe_label("retained_history")),
            ),
            ("progress_completed", PublicValue::Unsigned(1)),
            ("progress_total", PublicValue::Unsigned(2)),
        ] {
            assert_eq!(error.details().get(&static_detail_key(key)), Some(&value));
        }
    }
    let missing = GenerationId::from_bytes([114; 20]);
    let unavailable = execute(status(active.repository, missing)).unwrap_err();
    assert_eq!(unavailable.code(), ErrorCode::Busy);
    assert_eq!(unavailable.generation(), Some(missing));
    assert!(unavailable.retryable());
    assert_eq!(
        execute(status(active.repository, foreign.generation))
            .unwrap_err()
            .code(),
        ErrorCode::Conflict
    );
    for (base, head) in [(missing, foreign.generation), (foreign.generation, missing)] {
        assert_eq!(
            execute(history(active.repository, base, head))
                .unwrap_err()
                .code(),
            ErrorCode::Conflict
        );
    }
    let malformed = FirstSliceIpcRequest::HistoryCompare(daemon::HistoryCompareRequest {
        repository: Some(repository_to_wire(active.repository)),
        base: Some(daemon::FirstSliceRevisionSelector {
            selector: Some(daemon::first_slice_revision_selector::Selector::Generation(
                generation_to_wire(missing),
            )),
        }),
        head: Some(daemon::FirstSliceRevisionSelector { selector: None }),
        ..Default::default()
    });
    assert_eq!(
        execute(malformed).unwrap_err().code(),
        ErrorCode::InvalidArgument
    );
    let retained = restore
        .restore_retained_repository(
            active.repository,
            &BTreeSet::from([active.generation]),
            &cancellation,
        )
        .unwrap();
    lanes
        .service
        .write()
        .unwrap()
        .install_additional_deferred_restore(retained, &cancellation)
        .unwrap();
    for request in pinned_reads(&old_source) {
        match execute(request).unwrap() {
            FirstSliceIpcResponse::RepositoryStatus(response) => {
                assert_eq!(response.publication_state, "retained")
            }
            FirstSliceIpcResponse::CodeLocate(response) => assert!(!response.hits.is_empty()),
            FirstSliceIpcResponse::CodeOccurrences(response) => {
                assert!(!response.occurrences.is_empty())
            }
            _ => panic!("selected retained read response expected"),
        }
    }
    let wrong_hash = SourceRef::new(
        old_source.repository(),
        old_source.generation(),
        old_source.span(),
        ContentHash::from_bytes([115; 32]),
        None,
    );
    let wrong_hash = FirstSliceIpcRequest::CodeOccurrences(daemon::CodeOccurrencesRequest {
        schema_version: Some(schema_version()),
        source: Some(source_ref_to_wire(&wrong_hash)),
        roles: None,
    });
    assert_eq!(execute(wrong_hash).unwrap_err().code(), ErrorCode::Conflict);
    lanes
        .recovering_repositories
        .write()
        .unwrap()
        .remove(&active.repository);
    lanes.recovery_complete.store(true, Ordering::Release);
    assert_eq!(
        execute(status(active.repository, missing))
            .unwrap_err()
            .code(),
        ErrorCode::StaleGeneration
    );
    actor.join().unwrap();
}
