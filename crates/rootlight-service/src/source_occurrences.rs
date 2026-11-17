//! Source-owned occurrence reads keep canonical storage custody through execution.
//! Constructor and indexed-query work share the original caller limits and deadline.

use std::time::{Duration, Instant};

use rootlight_query::{
    SourceOccurrencesReadError, SourceOccurrencesReadRequest, SourceOccurrencesReadResult,
    read_source_occurrences,
};

use crate::{
    Cancellation, CatalogError, FirstSliceError, FirstSliceService, GenerationContext, QueryBudget,
    durable::canonical_reader::{
        CanonicalReadWork, CanonicalReaderExpectation, READER_WORKSPACE_BYTES,
    },
};

/// Closed storage-admission and complete occurrence-query failures.
#[derive(Debug, thiserror::Error)]
pub enum FirstSliceSourceOccurrencesError {
    /// Retained storage, custody, cancellation, or admission failed.
    #[error(transparent)]
    Service(#[from] FirstSliceError),
    /// The indexed query rejected source identity, stored facts, or a budget.
    #[error(transparent)]
    Read(#[from] SourceOccurrencesReadError<CatalogError>),
}

impl FirstSliceSourceOccurrencesError {
    /// Classifies a typed read failure for existing transport service errors.
    ///
    /// Backend cancellation and resource admission retain their established
    /// service mapping. Source-custody mismatch is stale-generation evidence;
    /// malformed stored records or provenance are integrity failures.
    #[must_use]
    pub fn into_service_error(self, cancellation: &Cancellation) -> FirstSliceError {
        use rootlight_storage::GenerationControlError;
        match self {
            Self::Service(error) => error,
            Self::Read(SourceOccurrencesReadError::Backend(error)) => {
                crate::map_catalog_error(&error, cancellation)
            }
            Self::Read(SourceOccurrencesReadError::Query(error)) => {
                crate::map_query_error(error, cancellation)
            }
            Self::Read(SourceOccurrencesReadError::Control(
                GenerationControlError::Cancelled { reason },
            )) => FirstSliceError::Cancelled(reason),
            Self::Read(SourceOccurrencesReadError::Control(
                GenerationControlError::BudgetExceeded {
                    resource,
                    observed,
                    limit,
                },
            )) => crate::generation_resource(resource).map_or(
                FirstSliceError::BudgetExceeded,
                |resource| FirstSliceError::ResourceLimit {
                    resource,
                    observed,
                    limit,
                },
            ),
            Self::Read(SourceOccurrencesReadError::InvalidSource) => {
                FirstSliceError::GenerationMismatch
            }
            Self::Read(
                SourceOccurrencesReadError::InvalidRecord
                | SourceOccurrencesReadError::InvalidPage
                | SourceOccurrencesReadError::ProvenanceMissing,
            ) => FirstSliceError::CatalogCorrupt,
        }
    }
}

impl FirstSliceService {
    /// Reads every matching occurrence in an exact retained physical source range.
    ///
    /// This synchronous call requires a durable canonical generation. It never
    /// hydrates an unloaded snapshot. The borrowed reader cannot escape, and its
    /// shared catalog fence excludes independent deferred-retirement Arc owners.
    /// Caller limits cover admission and execution; no partial result is returned.
    ///
    /// # Errors
    /// Returns typed service admission/integrity failures or the complete query's
    /// source, stored-record, cancellation, and budget errors. Fence contention is
    /// [`FirstSliceError::ResourceUnavailable`] and can be retried after readers drain.
    pub fn code_occurrences(
        &self,
        request: SourceOccurrencesReadRequest,
        budget: QueryBudget,
        cancellation: &Cancellation,
    ) -> Result<SourceOccurrencesReadResult, FirstSliceSourceOccurrencesError> {
        let started = Instant::now();
        SourceOccurrencesReadRequest::validate_budget(budget)
            .map_err(SourceOccurrencesReadError::Query)?;
        let mut work = CanonicalReadWork::new(started, budget);
        work.check(cancellation)?;
        let source = request.source();
        // A separate lazy query may hydrate under the cache mutex. This path
        // admits a bounded read instead of waiting behind that work.
        let metadata = {
            let cache = self.generation_cache.try_lock().map_err(|_| {
                FirstSliceError::ResourceUnavailable {
                    resource: crate::FirstSliceResource::DurableCatalogAccess,
                }
            })?;
            cache
                .generations
                .metadata(source.generation())
                .map_err(|_| FirstSliceError::GenerationNotFound)?
        };
        if metadata.repository() != source.repository() {
            return Err(FirstSliceError::GenerationMismatch.into());
        }
        let receipt = self
            .receipts
            .get(&source.generation())
            .ok_or(FirstSliceError::CatalogCorrupt)?;
        let root_identity = self
            .repositories
            .iter()
            .find_map(|(identity, repository)| {
                (*repository == receipt.repository).then_some(*identity)
            })
            .ok_or(FirstSliceError::CatalogCorrupt)?;
        let display_name = self
            .repository_display_names
            .get(&receipt.repository)
            .ok_or(FirstSliceError::CatalogCorrupt)?;
        let expected = CanonicalReaderExpectation {
            metadata,
            receipt,
            root_identity,
            display_name,
            root_path: self
                .repository_root_paths
                .get(&receipt.repository)
                .map(String::as_str),
            alias: self
                .repository_aliases
                .get(&receipt.repository)
                .map(String::as_str),
            metadata_sequence: self
                .repository_metadata_sequences
                .get(&receipt.repository)
                .copied()
                .unwrap_or(0),
        };
        let durable = self
            .durable
            .as_ref()
            .ok_or(FirstSliceError::LogicalGenerationRequiresReader)?;
        let admitted = work.remaining_budget(cancellation)?;
        let generation_budget = rootlight_storage::GenerationBudget::new(
            self.generation_budget
                .limit(rootlight_storage::GenerationResource::Rows)
                .min(admitted.max_rows()),
            self.generation_budget
                .limit(rootlight_storage::GenerationResource::SourceReferences)
                .min(admitted.max_rows()),
            self.generation_budget
                .limit(rootlight_storage::GenerationResource::TextBytes)
                .min((admitted.max_memory_bytes() / 64).max(1)),
        )
        .map_err(|_| FirstSliceError::BudgetExceeded)?;
        let context = GenerationContext::new(cancellation, generation_budget);
        let lease = durable.canonical_reader_lease(&expected, &context, &mut work)?;
        let query_budget = work.remaining_budget(cancellation)?;
        let result = read_source_occurrences(lease.reader(), request, &context, query_budget)?;
        work.check(cancellation)?;
        // Backend usage is recorded before its first final serialization. Charge
        // all wall time it omitted before admitting the final accounting pass.
        let unreported = unreported_elapsed(started.elapsed(), result.usage().elapsed_micros)?;
        let result = result
            .with_prelude_usage(
                work.rows(),
                READER_WORKSPACE_BYTES,
                unreported,
                budget,
                cancellation,
            )
            .map_err(SourceOccurrencesReadError::Query)?;
        work.check(cancellation)?;
        Ok(result)
    }
}

pub(super) fn unreported_elapsed(
    total: Duration,
    reported_micros: u64,
) -> Result<u64, FirstSliceError> {
    let actual_micros = u64::try_from(total.as_nanos().div_ceil(1_000))
        .map_err(|_| FirstSliceError::BudgetExceeded)?;
    Ok(actual_micros.saturating_sub(reported_micros))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreported_elapsed_includes_first_serialization_and_rounds_conservatively() {
        let constructor = 200_u64;
        let backend_reported = 200_u64;
        let first_serialization = 600_u64;
        let original_micros = 1_000_u64;
        assert!(constructor + backend_reported < original_micros);
        let total = Duration::from_micros(constructor + backend_reported + first_serialization)
            + Duration::from_nanos(1);
        let remainder = unreported_elapsed(total, backend_reported).unwrap();
        assert_eq!(remainder, 801);
        assert!(backend_reported + remainder > original_micros);
        assert_eq!(unreported_elapsed(Duration::from_nanos(1), 0).unwrap(), 1);
        assert_eq!(unreported_elapsed(Duration::from_micros(1), 2).unwrap(), 0);
    }
}
