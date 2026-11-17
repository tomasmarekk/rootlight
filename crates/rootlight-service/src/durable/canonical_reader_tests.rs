//! Real durable readers hold custody across direct catalog Arc retirement.
//! Independent owners exercise physical retention while snapshots remain unloaded.

use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use rootlight_ids::{GenerationIdentity, derive_generation};
use rootlight_ir::{OccurrenceRole, SourceRef};
use rootlight_query::{SourceOccurrencesReadError, SourceOccurrencesReadRequest};
use rootlight_runtime::RuntimePaths;
use tempfile::TempDir;

use super::*;
use crate::{FirstSliceService, FirstSliceSourceOccurrencesError};

struct Fixture {
    service: FirstSliceService,
    receipt: FirstSliceIndexReceipt,
    snapshot: GenerationSnapshot,
    paths: RuntimePaths,
    root: TempDir,
    _storage: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let storage = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        fs::write(
            root.path().join("lib.rs"),
            "pub fn measure() -> u32 { 1 }\npub fn use_value() -> u32 { measure() }\n",
        )
        .unwrap();
        let paths = RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime"))
            .unwrap();
        paths.prepare_owner().unwrap();
        let cancellation = Cancellation::new();
        let mut service =
            FirstSliceService::new_durable(2, paths.state_dir(), &cancellation).unwrap();
        let receipt = service
            .index_rust_fixture(root.path(), &cancellation)
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        assert_eq!(snapshot.document().files.len(), 1);
        assert!(!snapshot.document().occurrences.is_empty());
        assert!(receipt.oracle_allocated_bytes > 0);
        Self {
            service,
            receipt,
            snapshot,
            paths,
            root,
            _storage: storage,
        }
    }

    fn source(&self) -> SourceRef {
        self.snapshot
            .document()
            .occurrences
            .iter()
            .find(|record| record.role == OccurrenceRole::CallSite)
            .unwrap()
            .source
            .clone()
    }

    fn expected(&self) -> CanonicalReaderExpectation<'_> {
        let repository = self.receipt.repository;
        CanonicalReaderExpectation {
            metadata: self.snapshot.metadata(),
            receipt: &self.receipt,
            root_identity: self
                .service
                .repositories
                .iter()
                .find_map(|(identity, candidate)| (*candidate == repository).then_some(*identity))
                .unwrap(),
            display_name: &self.service.repository_display_names[&repository],
            root_path: self
                .service
                .repository_root_paths
                .get(&repository)
                .map(String::as_str),
            alias: self
                .service
                .repository_aliases
                .get(&repository)
                .map(String::as_str),
            metadata_sequence: self
                .service
                .repository_metadata_sequences
                .get(&repository)
                .copied()
                .unwrap_or(0),
        }
    }

    fn durable(&self) -> &Arc<DurableCatalog> {
        self.service.durable.as_ref().unwrap()
    }

    fn directory(&self) -> PathBuf {
        self.paths
            .state_dir()
            .join("first-slice/repositories")
            .join(self.receipt.repository.to_string())
            .join(self.receipt.generation.to_string())
    }

    fn lease<'a>(&'a self, cancellation: &Cancellation) -> CanonicalReaderLease<'a> {
        let context = GenerationContext::new(cancellation, GenerationBudget::default());
        let mut work = CanonicalReadWork::new(Instant::now(), QueryBudget::new());
        self.durable()
            .canonical_reader_lease(&self.expected(), &context, &mut work)
            .unwrap()
    }
}

fn tree(directory: &Path) -> BTreeMap<PathBuf, ContentHash> {
    let mut result = BTreeMap::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                result.insert(path.clone(), content_hash_bytes(&fs::read(path).unwrap()));
            }
        }
    }
    result
}

fn assert_available(durable: &DurableCatalog) {
    drop(try_retirement(&durable.retirement_fence).expect("failed reads release shared custody"));
}

#[test]
fn source_occurrences_reads_unloaded_canonical_without_rehydration_or_cropping() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let source = fixture.source();
    let mut expected = fixture
        .snapshot
        .document()
        .occurrences
        .iter()
        .filter(|record| record.source.span() == source.span())
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(expected.len(), 2);
    assert_eq!(
        expected
            .iter()
            .map(|record| record.role)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([OccurrenceRole::Reference, OccurrenceRole::CallSite])
    );
    expected.sort_by_key(|record| record.id);
    {
        let mut cache = fixture.service.generation_cache.lock().unwrap();
        assert!(
            cache
                .generations
                .unload(fixture.receipt.generation)
                .unwrap()
        );
        assert!(cache.reservations.is_empty());
    }
    let result = fixture
        .service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            QueryBudget::new(),
            &cancellation,
        )
        .unwrap();
    assert_eq!(result.source(), &fixture.source());
    assert_eq!(result.occurrences(), expected);
    assert!(result.execution().is_complete());
    assert_eq!(result.usage().source_bytes, 0);
    let cache = fixture.service.generation_cache.lock().unwrap();
    assert!(!cache.generations.is_loaded(fixture.receipt.generation));
    assert!(cache.reservations.is_empty());
    assert_available(fixture.durable());
}

#[test]
fn canonical_reader_excludes_direct_arc_retirement_and_retry_succeeds() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let lease = fixture.lease(&cancellation);
    let before = tree(&fixture.paths.state_dir().join("first-slice"));
    let durable = Arc::clone(fixture.durable());
    let repository = fixture.receipt.repository;
    let generation = fixture.receipt.generation;
    let refused = std::thread::spawn(move || {
        (
            durable.remove_repository(repository),
            durable.compact_repository(repository, &BTreeSet::from([generation])),
            durable.activate_existing(repository, generation, 2, 2, 1, None),
            durable.write_repository_metadata(DurableRepositoryMetadata {
                version: REPOSITORY_METADATA_VERSION,
                sequence: 1,
                repository,
                root_path: None,
                alias: Some("updated".to_owned()),
            }),
        )
    })
    .join()
    .unwrap();
    assert_eq!(refused.0, Err(unavailable()));
    assert_eq!(refused.1, Err(unavailable()));
    assert_eq!(refused.2, Err(unavailable()));
    assert_eq!(refused.3, Err(unavailable()));
    assert_eq!(tree(&fixture.paths.state_dir().join("first-slice")), before);
    assert_eq!(lease.reader().metadata(), fixture.snapshot.metadata());
    drop(lease);
    fixture
        .durable()
        .compact_repository(repository, &BTreeSet::from([generation]))
        .unwrap();
    assert_eq!(tree(&fixture.paths.state_dir().join("first-slice")), before);
    fixture.durable().remove_repository(repository).unwrap();
    assert!(!fixture.directory().exists());
}

#[test]
fn independent_deferred_restore_busy_is_not_corruption_and_is_retryable() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let deferred = crate::FirstSliceDeferredRestore {
        durable: Arc::clone(fixture.durable()),
        active_targets: Vec::new(),
        generation_cache: Arc::clone(&fixture.service.generation_cache),
    };
    let lease = fixture.lease(&cancellation);
    let before = tree(&fixture.paths.state_dir().join("first-slice"));
    assert_eq!(
        deferred.restore(&cancellation).err().unwrap(),
        unavailable()
    );
    assert_eq!(tree(&fixture.paths.state_dir().join("first-slice")), before);
    assert_eq!(
        fs::read_dir(fixture.paths.state_dir().join("first-slice/quarantine"))
            .unwrap()
            .count(),
        0
    );
    drop(lease);
    let restored = deferred.restore(&cancellation).unwrap();
    assert_eq!(
        restored.generation_ids(),
        BTreeSet::from([fixture.receipt.generation])
    );
    drop(restored);
    assert_eq!(tree(&fixture.paths.state_dir().join("first-slice")), before);
    assert_available(fixture.durable());
}

#[test]
fn restore_visitors_never_inherit_exclusive_reader_fence() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let mut generation_visits = 0;
    let mut completion_visits = 0;
    fixture
        .durable()
        .restore_progressively(&cancellation, |event| {
            let lease = fixture.lease(&cancellation);
            assert_eq!(lease.reader().metadata(), fixture.snapshot.metadata());
            match event {
                ProgressiveRestoreEvent::Generation(_) => generation_visits += 1,
                ProgressiveRestoreEvent::RepositoryComplete { .. } => completion_visits += 1,
            }
            Ok(())
        })
        .unwrap();
    assert_eq!((generation_visits, completion_visits), (1, 1));
    assert_available(fixture.durable());
}

#[test]
fn service_read_lock_drains_query_before_ordinary_index_activation() {
    let fixture = Fixture::new();
    let Fixture {
        service,
        root,
        _storage,
        paths: _paths,
        receipt,
        snapshot: _,
    } = fixture;
    let service = RwLock::new(service);
    let cancellation = Cancellation::new();
    {
        let read = service.read().unwrap();
        let metadata = read.generation_metadata(receipt.generation).unwrap();
        let root_identity = *read.repositories.keys().next().unwrap();
        let expected = CanonicalReaderExpectation {
            metadata,
            receipt: &receipt,
            root_identity,
            display_name: &read.repository_display_names[&receipt.repository],
            root_path: read
                .repository_root_paths
                .get(&receipt.repository)
                .map(String::as_str),
            alias: read
                .repository_aliases
                .get(&receipt.repository)
                .map(String::as_str),
            metadata_sequence: read
                .repository_metadata_sequences
                .get(&receipt.repository)
                .copied()
                .unwrap_or(0),
        };
        let context = GenerationContext::new(&cancellation, GenerationBudget::default());
        let mut work = CanonicalReadWork::new(Instant::now(), QueryBudget::new());
        let lease = read
            .durable
            .as_ref()
            .unwrap()
            .canonical_reader_lease(&expected, &context, &mut work)
            .unwrap();
        assert!(matches!(
            service.try_write(),
            Err(std::sync::TryLockError::WouldBlock)
        ));
        assert_eq!(lease.reader().metadata(), metadata);
    }
    fs::write(
        root.path().join("lib.rs"),
        "pub fn changed() -> u32 { 2 }\n",
    )
    .unwrap();
    let mut write = service.write().unwrap();
    let next = write
        .index_rust_fixture(root.path(), &cancellation)
        .unwrap();
    assert_eq!(next.parent, Some(receipt.generation));
    assert_ne!(next.generation, receipt.generation);
    assert_available(write.durable.as_ref().unwrap());
}

#[test]
fn canonical_reader_manifest_and_retained_identity_mismatches_release_fence() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    let path = fixture.directory().join(MANIFEST_FILENAME);
    let original = fs::read(&path).unwrap();
    for defect in ["receipt", "root", "name", "version", "json"] {
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        match defect {
            "receipt" => value["receipt"]["oracle_allocated_bytes"] = serde_json::json!(1),
            "root" => {
                value["root_identity"] =
                    serde_json::to_value(ContentHash::from_bytes([7; 32])).unwrap()
            }
            "name" => value["display_name"] = serde_json::json!("other"),
            "version" => value["version"] = serde_json::json!(u16::MAX),
            _ => {}
        }
        fs::write(
            &path,
            if defect == "json" {
                b"{".to_vec()
            } else {
                serde_json::to_vec(&value).unwrap()
            },
        )
        .unwrap();
        let mut work = CanonicalReadWork::new(Instant::now(), QueryBudget::new());
        assert_eq!(
            fixture
                .durable()
                .canonical_reader_lease(&fixture.expected(), &context, &mut work)
                .err()
                .unwrap(),
            FirstSliceError::CatalogCorrupt,
            "{defect}"
        );
        assert_available(fixture.durable());
    }
    fs::write(path, original).unwrap();
    let mut expected = fixture.expected();
    let metadata = expected.metadata;
    let manifest_hash = ContentHash::from_bytes([9; 32]);
    let generation = derive_generation(GenerationIdentity {
        repository: metadata.repository(),
        parent: metadata.parent(),
        manifest_hash,
        config_hash: metadata.configuration_hash(),
        provider_set_hash: metadata.provider_set_hash(),
        format_version: (u32::from(metadata.contract_version().major()) << 16)
            | u32::from(metadata.contract_version().minor()),
    })
    .id();
    expected.metadata = GenerationMetadata::new_for_contract(
        metadata.contract_version(),
        metadata.repository(),
        generation,
        metadata.parent(),
        manifest_hash,
        metadata.configuration_hash(),
        metadata.provider_set_hash(),
    )
    .unwrap();
    let mut work = CanonicalReadWork::new(Instant::now(), QueryBudget::new());
    assert_eq!(
        fixture
            .durable()
            .canonical_reader_lease(&expected, &context, &mut work)
            .err()
            .unwrap(),
        FirstSliceError::CatalogCorrupt
    );
    assert_available(fixture.durable());
    drop(fixture.lease(&cancellation));
}

#[test]
fn stale_source_and_backend_budget_failures_release_custody() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let source = fixture.source();
    let wrong_hash = SourceRef::new(
        source.repository(),
        source.generation(),
        source.span(),
        ContentHash::from_bytes([1; 32]),
        None,
    );
    assert!(matches!(
        fixture.service.code_occurrences(
            SourceOccurrencesReadRequest::new(wrong_hash, None),
            QueryBudget::new(),
            &cancellation,
        ),
        Err(FirstSliceSourceOccurrencesError::Read(
            SourceOccurrencesReadError::InvalidSource
        ))
    ));
    assert_available(fixture.durable());
    let result = fixture.service.code_occurrences(
        SourceOccurrencesReadRequest::new(source, None),
        QueryBudget::new().with_max_results(1),
        &cancellation,
    );
    assert!(matches!(
        result,
        Err(FirstSliceSourceOccurrencesError::Read(
            SourceOccurrencesReadError::Query(_)
        ))
    ));
    assert_available(fixture.durable());
}

#[test]
fn corrupted_database_and_snapshot_only_refusal_release_custody() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let path = fixture.directory().join(rootlight_catalog::ORACLE_FILENAME);
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"not a database").unwrap();
    assert!(
        fixture
            .service
            .code_occurrences(
                SourceOccurrencesReadRequest::new(fixture.source(), None),
                QueryBudget::new(),
                &cancellation,
            )
            .is_err()
    );
    assert_available(fixture.durable());
    fs::write(path, original).unwrap();
    let mut value: DurableGenerationManifest =
        serde_json::from_slice(&fs::read(fixture.directory().join(MANIFEST_FILENAME)).unwrap())
            .unwrap();
    value.receipt.oracle_allocated_bytes = 0;
    fs::write(
        fixture.directory().join(MANIFEST_FILENAME),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    let mut receipt = fixture.receipt.clone();
    receipt.oracle_allocated_bytes = 0;
    let mut expected = fixture.expected();
    expected.receipt = &receipt;
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    let mut work = CanonicalReadWork::new(Instant::now(), QueryBudget::new());
    assert_eq!(
        fixture
            .durable()
            .canonical_reader_lease(&expected, &context, &mut work)
            .err()
            .unwrap(),
        FirstSliceError::LogicalGenerationRequiresReader
    );
    assert_available(fixture.durable());
}

#[test]
fn source_read_error_classification_retains_admission_control_and_custody() {
    use rootlight_query::{QueryError, QueryResource};
    use rootlight_storage::{GenerationControlError, GenerationResource};
    let cancellation = Cancellation::new();
    assert_eq!(
        FirstSliceSourceOccurrencesError::Service(unavailable()).into_service_error(&cancellation),
        unavailable()
    );
    assert_eq!(
        FirstSliceSourceOccurrencesError::Read(SourceOccurrencesReadError::InvalidSource)
            .into_service_error(&cancellation),
        FirstSliceError::GenerationMismatch
    );
    for error in [
        SourceOccurrencesReadError::InvalidRecord,
        SourceOccurrencesReadError::InvalidPage,
        SourceOccurrencesReadError::ProvenanceMissing,
    ] {
        assert_eq!(
            FirstSliceSourceOccurrencesError::Read(error).into_service_error(&cancellation),
            FirstSliceError::CatalogCorrupt
        );
    }
    assert_eq!(
        FirstSliceSourceOccurrencesError::Read(SourceOccurrencesReadError::Query(
            QueryError::BudgetExceeded {
                resource: QueryResource::Rows,
                limit: 1
            }
        ))
        .into_service_error(&cancellation),
        FirstSliceError::BudgetExceeded
    );
    assert_eq!(
        FirstSliceSourceOccurrencesError::Read(SourceOccurrencesReadError::Control(
            GenerationControlError::Cancelled {
                reason: CancellationReason::ClientRequest
            }
        ))
        .into_service_error(&cancellation),
        FirstSliceError::Cancelled(CancellationReason::ClientRequest)
    );
    assert_eq!(
        FirstSliceSourceOccurrencesError::Read(SourceOccurrencesReadError::Control(
            GenerationControlError::BudgetExceeded {
                resource: GenerationResource::Rows,
                observed: 2,
                limit: 1
            }
        ))
        .into_service_error(&cancellation),
        FirstSliceError::ResourceLimit {
            resource: crate::FirstSliceResource::GenerationRows,
            observed: 2,
            limit: 1
        }
    );
}

#[test]
fn cancellation_deadline_and_constructor_budget_fail_before_retirement() {
    let fixture = Fixture::new();
    for cancellation in [
        {
            let token = Cancellation::new();
            token.cancel(CancellationReason::ClientRequest);
            token
        },
        Cancellation::with_deadline(Instant::now() - Duration::from_secs(1)),
    ] {
        let result = fixture.service.code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            QueryBudget::new(),
            &cancellation,
        );
        assert!(matches!(
            result,
            Err(FirstSliceSourceOccurrencesError::Service(
                FirstSliceError::Cancelled(_)
            ))
        ));
        assert_available(fixture.durable());
    }
    let cancellation = Cancellation::new();
    let elapsed =
        CanonicalReadWork::new(Instant::now() - Duration::from_secs(3), QueryBudget::new());
    assert_eq!(
        elapsed.remaining_budget(&cancellation),
        Err(FirstSliceError::BudgetExceeded)
    );
    let mut work = CanonicalReadWork::new(Instant::now(), QueryBudget::new().with_max_rows(1));
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    assert_eq!(
        fixture
            .durable()
            .canonical_reader_lease(&fixture.expected(), &context, &mut work)
            .err()
            .unwrap(),
        FirstSliceError::BudgetExceeded
    );
    assert_available(fixture.durable());
    let held = try_retirement(&fixture.durable().retirement_fence).unwrap();
    let mut work = CanonicalReadWork::new(Instant::now(), QueryBudget::new());
    assert_eq!(
        fixture
            .durable()
            .canonical_reader_lease(&fixture.expected(), &context, &mut work)
            .err()
            .unwrap(),
        unavailable()
    );
    drop(held);
    drop(fixture.lease(&cancellation));
}

#[test]
fn retained_metadata_contention_is_bounded_retryable_admission() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let cache = fixture.service.generation_cache.lock().unwrap();
    let error = fixture
        .service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            QueryBudget::new(),
            &cancellation,
        )
        .err()
        .unwrap();
    assert_eq!(error.into_service_error(&cancellation), unavailable());
    drop(cache);
    assert!(
        fixture
            .service
            .code_occurrences(
                SourceOccurrencesReadRequest::new(fixture.source(), None),
                QueryBudget::new(),
                &cancellation,
            )
            .is_ok()
    );
    assert_available(fixture.durable());
}

#[test]
fn constructor_and_backend_share_original_row_and_memory_admission() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    let mut work = CanonicalReadWork::new(Instant::now(), QueryBudget::new());
    drop(
        fixture
            .durable()
            .canonical_reader_lease(&fixture.expected(), &context, &mut work)
            .unwrap(),
    );
    let prelude_rows = work.rows();
    let complete = fixture
        .service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            QueryBudget::new(),
            &cancellation,
        )
        .unwrap();
    let backend_rows = complete.usage().rows.checked_sub(prelude_rows).unwrap();
    assert!(prelude_rows > 0 && backend_rows > 0);
    let individual_maximum = prelude_rows.max(backend_rows);
    assert!(prelude_rows <= individual_maximum && backend_rows <= individual_maximum);
    assert!(complete.usage().rows > individual_maximum);
    let combined = fixture
        .service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            QueryBudget::new().with_max_rows(individual_maximum),
            &cancellation,
        )
        .err()
        .unwrap()
        .into_service_error(&cancellation);
    assert!(matches!(
        combined,
        FirstSliceError::BudgetExceeded
            | FirstSliceError::ResourceLimit {
                resource: crate::FirstSliceResource::GenerationRows,
                ..
            }
    ));
    let no_remainder = fixture
        .service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            QueryBudget::new().with_max_rows(prelude_rows),
            &cancellation,
        )
        .err()
        .unwrap();
    assert!(matches!(
        no_remainder,
        FirstSliceSourceOccurrencesError::Service(FirstSliceError::BudgetExceeded)
    ));
    let memory = fixture
        .service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            QueryBudget::new().with_max_memory_bytes(READER_WORKSPACE_BYTES + 1_024),
            &cancellation,
        )
        .err()
        .unwrap();
    assert!(matches!(
        memory,
        FirstSliceSourceOccurrencesError::Read(SourceOccurrencesReadError::Query(
            rootlight_query::QueryError::PlanRejected {
                resource: rootlight_query::QueryResource::MemoryBytes
            }
        ))
    ));
    assert_available(fixture.durable());
}

#[test]
fn invalid_caller_budget_precedes_busy_metadata_or_storage() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let _cache = fixture.service.generation_cache.lock().unwrap();
    let _retirement = try_retirement(&fixture.durable().retirement_fence).unwrap();
    let error = fixture
        .service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            QueryBudget::new().with_max_rows(0),
            &cancellation,
        )
        .err()
        .unwrap();
    assert!(matches!(
        error,
        FirstSliceSourceOccurrencesError::Read(SourceOccurrencesReadError::Query(
            rootlight_query::QueryError::InvalidBudget {
                resource: rootlight_query::QueryResource::Rows,
                ..
            }
        ))
    ));
}

#[test]
fn completed_backend_serialization_cannot_refresh_final_deadline() {
    let fixture = Fixture::new();
    let cancellation = Cancellation::new();
    let budget = QueryBudget::new();
    let result = fixture
        .service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(fixture.source(), None),
            budget,
            &cancellation,
        )
        .unwrap();
    let reported = result.usage().elapsed_micros;
    assert!(Duration::from_micros(reported) < budget.max_duration());
    // Model the already completed first serialization consuming the remainder.
    // The caller accounts actual wall time, not a new duration from stale usage.
    let total = budget.max_duration() + Duration::from_nanos(1);
    let additional = crate::source_occurrences::unreported_elapsed(total, reported).unwrap();
    assert!(matches!(
        result.with_prelude_usage(0, 0, additional, budget, &cancellation),
        Err(rootlight_query::QueryError::Cancelled(
            CancellationReason::DeadlineExceeded
        ))
    ));
    assert_available(fixture.durable());
}
