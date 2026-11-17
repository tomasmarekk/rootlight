//! Borrowed canonical reads exclude catalog retirement without loading a snapshot.
//! Shared custody also covers deferred-restoration owners outside the service borrow.

use std::{
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Instant,
};

use rootlight_catalog::CanonicalIndexedReader;
use rootlight_query::QueryBudget;

use super::*;

// Logical scratch for bounded manifest decoding, fixed schema metadata, paths,
// and reader/handle bookkeeping. This is not a native SQLite cache/RSS measure.
// Drop the decoded manifest before opening the indexed connection.
pub(crate) const READER_WORKSPACE_BYTES: u64 = 1024 * 1024;

pub(super) struct CatalogRetirementGuard<'a> {
    _guard: RwLockWriteGuard<'a, ()>,
}

pub(super) fn try_retirement(
    fence: &RwLock<()>,
) -> Result<CatalogRetirementGuard<'_>, FirstSliceError> {
    Ok(CatalogRetirementGuard {
        _guard: fence.try_write().map_err(|_| unavailable())?,
    })
}

fn unavailable() -> FirstSliceError {
    FirstSliceError::ResourceUnavailable {
        resource: crate::FirstSliceResource::DurableCatalogAccess,
    }
}

/// Service-owned authority expected at the same borrowed generation.
pub(crate) struct CanonicalReaderExpectation<'a> {
    pub(crate) metadata: GenerationMetadata,
    pub(crate) receipt: &'a FirstSliceIndexReceipt,
    pub(crate) root_identity: ContentHash,
    pub(crate) display_name: &'a str,
    pub(crate) root_path: Option<&'a str>,
    pub(crate) alias: Option<&'a str>,
    pub(crate) metadata_sequence: u64,
}

/// A reader and private directory capabilities protected by a real shared guard.
///
/// The synchronous service call cannot return this owner or its reader. Fields
/// drop in order, releasing the database and directories before the fence.
pub(crate) struct CanonicalReaderLease<'catalog> {
    reader: CanonicalIndexedReader,
    _generation: PrivateDirectory<'static>,
    _repository: PrivateDirectory<'static>,
    _guard: RwLockReadGuard<'catalog, ()>,
}

impl CanonicalReaderLease<'_> {
    pub(crate) fn reader(&self) -> &CanonicalIndexedReader {
        &self.reader
    }
}

pub(crate) struct CanonicalReadWork {
    started: Instant,
    budget: QueryBudget,
    rows: u64,
}

impl CanonicalReadWork {
    pub(crate) fn new(started: Instant, budget: QueryBudget) -> Self {
        Self {
            started,
            budget,
            rows: 0,
        }
    }

    pub(crate) fn check(&self, cancellation: &Cancellation) -> Result<(), FirstSliceError> {
        check_cancellation(cancellation)?;
        if self.started.elapsed() >= self.budget.max_duration() {
            return Err(FirstSliceError::BudgetExceeded);
        }
        Ok(())
    }

    pub(crate) const fn rows(&self) -> u64 {
        self.rows
    }

    fn row(&mut self, cancellation: &Cancellation) -> Result<(), FirstSliceError> {
        self.check(cancellation)?;
        self.rows = self.rows.checked_add(1).ok_or(FirstSliceError::Limits)?;
        if self.rows > self.budget.max_rows() {
            return Err(FirstSliceError::BudgetExceeded);
        }
        Ok(())
    }

    pub(crate) fn remaining_budget(
        &self,
        cancellation: &Cancellation,
    ) -> Result<QueryBudget, FirstSliceError> {
        self.check(cancellation)?;
        let duration = self
            .budget
            .max_duration()
            .checked_sub(self.started.elapsed())
            .filter(|duration| !duration.is_zero())
            .ok_or(FirstSliceError::BudgetExceeded)?;
        let rows = self
            .budget
            .max_rows()
            .checked_sub(self.rows)
            .filter(|rows| *rows > 0)
            .ok_or(FirstSliceError::BudgetExceeded)?;
        let memory = self
            .budget
            .max_memory_bytes()
            .checked_sub(READER_WORKSPACE_BYTES)
            .filter(|memory| *memory > 0)
            .ok_or(FirstSliceError::BudgetExceeded)?;
        Ok(self
            .budget
            .with_max_rows(rows)
            .with_max_memory_bytes(memory)
            .reduce_max_duration(duration))
    }
}

impl DurableCatalog {
    pub(crate) fn canonical_reader_lease<'catalog>(
        &'catalog self,
        expected: &CanonicalReaderExpectation<'_>,
        context: &GenerationContext<'_>,
        work: &mut CanonicalReadWork,
    ) -> Result<CanonicalReaderLease<'catalog>, FirstSliceError> {
        let cancellation = context.cancellation();
        work.check(cancellation)?;
        if work.budget.max_memory_bytes() <= READER_WORKSPACE_BYTES {
            return Err(FirstSliceError::BudgetExceeded);
        }
        let guard = self
            .retirement_fence
            .try_read()
            .map_err(|_| unavailable())?;
        work.check(cancellation)?;
        let receipt = expected.receipt;
        if receipt.repository != expected.metadata.repository()
            || receipt.generation != expected.metadata.generation()
            || receipt.parent != expected.metadata.parent()
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let repository = PrivateDirectory::open(
            self.repositories.capability(),
            OsStr::new(&receipt.repository.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        let entries = repository
            .capability()
            .entries()
            .map_err(|_| FirstSliceError::Catalog)?;
        let mut published = false;
        let mut metadata_name = None;
        for (index, entry) in entries.enumerate() {
            work.row(cancellation)?;
            if index >= MAX_DURABLE_ENTRIES {
                return Err(FirstSliceError::Retention);
            }
            let name = entry.map_err(|_| FirstSliceError::Catalog)?.file_name();
            let text = name.to_str().ok_or(FirstSliceError::CatalogCorrupt)?;
            if let Some((sequence, generation)) = parse_activation_name(text)
                && generation == receipt.generation
            {
                // The name is only a candidate; authenticate its marker body.
                read_operation::matching_marker(
                    &repository,
                    &name,
                    sequence,
                    generation,
                    cancellation,
                )?;
                published = true;
            } else if let Some(sequence) = parse_metadata_name(text)
                && metadata_name
                    .as_ref()
                    .is_none_or(|(latest, _): &(u64, OsString)| *latest < sequence)
            {
                metadata_name = Some((sequence, name));
            }
        }
        work.check(cancellation)?;
        if !published {
            return Err(FirstSliceError::GenerationNotFound);
        }
        let generation = PrivateDirectory::open(
            repository.capability(),
            OsStr::new(&receipt.generation.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        work.row(cancellation)?;
        let encoded = generation
            .read_file_bounded_cancellable(
                OsStr::new(MANIFEST_FILENAME),
                MAX_MANIFEST_BYTES,
                cancellation,
            )
            .map_err(map_private_read_error)?;
        let manifest: DurableGenerationManifest =
            serde_json::from_slice(&encoded).map_err(|_| FirstSliceError::CatalogCorrupt)?;
        work.check(cancellation)?;
        let mut persisted_receipt = receipt.clone();
        persisted_receipt.logical_snapshot = None;
        if manifest.receipt != persisted_receipt
            || manifest.root_identity != expected.root_identity
            || manifest.display_name != expected.display_name
            || !valid_repository_root_path(manifest.root_path.as_deref())
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        source_authority::manifest_source_layout(&manifest)?;
        if matches!(
            manifest.version,
            PACKED_GENERATION_MANIFEST_VERSION
                | CATALOG_GENERATION_MANIFEST_VERSION
                | RAW_CATALOG_GENERATION_MANIFEST_VERSION
                | GENERATION_MANIFEST_VERSION
        ) && let Some(root_path) = manifest.root_path.as_deref()
            && !root_path.contains('\u{fffd}')
            && (!Path::new(root_path).is_absolute()
                || persisted_repository_path_hash(root_path)? != manifest.root_identity)
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        if let Some((sequence, name)) = metadata_name {
            work.row(cancellation)?;
            let metadata =
                read_repository_metadata(receipt.repository, &repository, &name, sequence)?;
            work.check(cancellation)?;
            if sequence != expected.metadata_sequence
                || metadata.root_path.as_deref() != expected.root_path
                || metadata.alias.as_deref() != expected.alias
            {
                return Err(FirstSliceError::CatalogCorrupt);
            }
        } else if expected.metadata_sequence != 0
            || expected.alias.is_some()
            || manifest.root_path.as_deref() != expected.root_path
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        // Snapshot-only publication is valid, but cannot supply this capability.
        if receipt.oracle_allocated_bytes == 0 {
            return Err(FirstSliceError::LogicalGenerationRequiresReader);
        }
        drop(manifest);
        drop(encoded);
        drop(persisted_receipt);
        work.check(cancellation)?;
        let path = self
            .repositories_path
            .join(receipt.repository.to_string())
            .join(receipt.generation.to_string());
        work.row(cancellation)?;
        let reader = CanonicalIndexedReader::open_in(
            &path,
            expected.metadata,
            receipt.indexed_files,
            receipt.entities,
            receipt.oracle_allocated_bytes,
            context,
        )
        .map_err(|error| map_catalog_error(&error, cancellation))?;
        work.check(cancellation)?;
        if reader.metadata() != expected.metadata
            || reader.stats().layout() != GenerationStatsLayout::CanonicalOracle
            || reader.stats().files() != receipt.indexed_files
            || reader.stats().entities() != receipt.entities
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        Ok(CanonicalReaderLease {
            reader,
            _generation: generation,
            _repository: repository,
            _guard: guard,
        })
    }
}

#[cfg(test)]
#[path = "canonical_reader_tests.rs"]
mod tests;
