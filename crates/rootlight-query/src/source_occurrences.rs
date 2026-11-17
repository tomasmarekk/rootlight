//! Exact source-occurrence reads through immutable file-indexed pages.
//! A successful read exhausts the selected file; stored candidate uncertainty
//! survives independently of query completeness and no candidate vector is cropped.

use std::{
    collections::BTreeSet,
    error::Error,
    mem,
    time::{Duration, Instant},
};

use rootlight_cancel::{Cancellation, CancellationReason};

use rootlight_ids::{ContentHash, FactId, GenerationId, RepositoryId};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, CoverageStatus, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, ProducerIdentity, ProducerKind, ProvenanceRecord, SourceRef,
    derive_provenance_record_id_with_checkpoint,
};
use rootlight_storage::{
    GenerationBudget, GenerationContext, GenerationControlError, GenerationReadLimit,
    GenerationReader, GenerationResource, OccurrenceReadRequest, ReadPageCompleteness,
};
use serde::Serialize;

use crate::model::{checked_add, checked_u128_to_u64, checked_usize_to_u64};
use crate::service::{QueryControl, serialized_size};
use crate::{ExecutionCompleteness, QueryBudget, QueryError, QueryResource, RepositoryDataTrust};

const BACKEND_PAGE_ITEMS: u32 = 64;

/// An exact immutable source selection with an optional closed role union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceOccurrencesReadRequest {
    source: SourceRef,
    roles: Option<BTreeSet<OccurrenceRole>>,
}

impl SourceOccurrencesReadRequest {
    /// Validates caller limits before a service acquires an immutable reader lease.
    ///
    /// # Errors
    /// Returns the existing query budget error without performing storage work.
    pub fn validate_budget(budget: QueryBudget) -> Result<(), QueryError> {
        budget.validate()
    }

    /// Selects exact source geometry. An absent filter selects all roles; an empty union selects none.
    #[must_use]
    pub const fn new(source: SourceRef, roles: Option<BTreeSet<OccurrenceRole>>) -> Self {
        Self { source, roles }
    }

    /// Borrows the generation-bound source selector. Its line hint is advisory.
    #[must_use]
    pub const fn source(&self) -> &SourceRef {
        &self.source
    }

    /// Borrows the optional role union without widening an explicitly empty filter.
    #[must_use]
    pub const fn roles(&self) -> Option<&BTreeSet<OccurrenceRole>> {
        self.roles.as_ref()
    }
}

/// Stored producer scalars keyed by the original provenance fact identity.
///
/// Source-input lists and derivation graphs are not expanded by this projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OccurrenceProducer {
    /// Original retained provenance identity.
    pub id: FactId,
    /// Owning repository.
    pub repository: RepositoryId,
    /// Owning immutable generation.
    pub generation: GenerationId,
    /// Retained producer class.
    pub producer_kind: ProducerKind,
    /// Retained producer name, version and configuration identity.
    pub producer: ProducerIdentity,
    /// Original executable or immutable-package digest.
    pub binary_digest: ContentHash,
    /// Retained grammar, compiler or frontend label.
    pub frontend_version: Option<String>,
    /// Retained language identity.
    pub language: String,
    /// Retained analysis tier.
    pub tier: AnalysisTier,
    /// Retained build-context interpretation identity.
    pub build_context: BuildContextIdentity,
    /// Retained deterministic rule label.
    pub rule: Option<String>,
}

impl From<&ProvenanceRecord> for OccurrenceProducer {
    fn from(record: &ProvenanceRecord) -> Self {
        Self {
            id: record.id,
            repository: record.repository,
            generation: record.generation,
            producer_kind: record.producer_kind,
            producer: record.producer.clone(),
            binary_digest: record.binary_digest,
            frontend_version: record.frontend_version.clone(),
            language: record.language.clone(),
            tier: record.tier,
            build_context: record.build_context,
            rule: record.rule.clone(),
        }
    }
}

/// Cooperative indexed-read and response accounting, rather than process RSS.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceOccurrencesReadUsage {
    /// Logical file, occurrence, candidate and producer-evidence entries inspected, including probes.
    pub rows: u64,
    /// Exact source occurrences returned, never the count of inferred targets.
    pub results: u64,
    /// Authored source bytes read or returned; this metadata query returns zero.
    pub source_bytes: u64,
    /// Conservative admitted backend and owned-response workspace.
    pub memory_upper_bytes: u64,
    /// Exact serialized result bytes, including these counters.
    pub json_bytes: u64,
    /// Conservative UTF-8-byte token ceiling for the complete result.
    pub estimated_tokens: u64,
    /// Query duration before fixed-point serialization accounting.
    pub elapsed_micros: u64,
}

/// All exact source matches with original targets and independent enumeration completeness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceOccurrencesReadResult {
    source: SourceRef,
    occurrences: Vec<OccurrenceRecord>,
    provenance: Vec<OccurrenceProducer>,
    execution: ExecutionCompleteness,
    usage: SourceOccurrencesReadUsage,
    trust: RepositoryDataTrust,
}

impl SourceOccurrencesReadResult {
    /// Borrows the exact current source selection.
    #[must_use]
    pub const fn source(&self) -> &SourceRef {
        &self.source
    }

    /// Borrows complete matching records in persisted fact-ID order.
    #[must_use]
    pub fn occurrences(&self) -> &[OccurrenceRecord] {
        &self.occurrences
    }

    /// Borrows selected producer scalars in provenance-ID order.
    #[must_use]
    pub fn provenance(&self) -> &[OccurrenceProducer] {
        &self.provenance
    }

    /// Reports query enumeration completeness, independently of target completeness.
    #[must_use]
    pub const fn execution(&self) -> &ExecutionCompleteness {
        &self.execution
    }

    /// Borrows bounded work and exact output counters.
    #[must_use]
    pub const fn usage(&self) -> &SourceOccurrencesReadUsage {
        &self.usage
    }

    /// Accounts admitted work outside the recorded interval and remeasures the result.
    ///
    /// The service first subtracts constructor resource use from the backend's
    /// budget; this method does not authorize work or allocation retrospectively.
    /// `budget` is the original validated caller budget. `elapsed_micros` covers
    /// wall time absent from the recorded interval, including preparation and
    /// completed backend serialization, using the same cancellation token.
    ///
    /// # Errors
    /// Returns an existing budget, cancellation or encoding error without a partial result.
    pub fn with_prelude_usage(
        mut self,
        rows: u64,
        memory_upper_bytes: u64,
        elapsed_micros: u64,
        budget: QueryBudget,
        cancellation: &Cancellation,
    ) -> Result<Self, QueryError> {
        SourceOccurrencesReadRequest::validate_budget(budget)?;
        cancellation
            .check()
            .map_err(|error| QueryError::Cancelled(error.reason()))?;
        self.usage.rows = checked_add(
            self.usage.rows,
            rows,
            QueryResource::Rows,
            budget.max_rows(),
        )?;
        self.usage.memory_upper_bytes = checked_add(
            self.usage.memory_upper_bytes,
            memory_upper_bytes,
            QueryResource::MemoryBytes,
            budget.max_memory_bytes(),
        )?;
        self.usage.elapsed_micros = self
            .usage
            .elapsed_micros
            .checked_add(elapsed_micros)
            .ok_or(QueryError::Cancelled(CancellationReason::DeadlineExceeded))?;
        let remaining = budget
            .max_duration()
            .checked_sub(Duration::from_micros(self.usage.elapsed_micros))
            .filter(|remaining| !remaining.is_zero())
            .ok_or(QueryError::Cancelled(CancellationReason::DeadlineExceeded))?;
        let control = QueryControl::new(cancellation, remaining);
        finish_result(self, budget, &control)
    }
}

/// Source-redacted failures; no partial result is returned after a late refusal.
#[derive(Debug, thiserror::Error)]
pub enum SourceOccurrencesReadError<E: Error + Send + Sync + 'static> {
    /// The immutable indexed reader refused work.
    #[error("source occurrence generation read failed")]
    Backend(#[source] E),
    /// Existing query admission or cancellation refused work.
    #[error(transparent)]
    Query(#[from] QueryError),
    /// Existing generation admission or cancellation refused work.
    #[error(transparent)]
    Control(#[from] GenerationControlError),
    /// The file, hash, geometry or owning source metadata is inconsistent.
    #[error("source occurrence selector is not current for the pinned file")]
    InvalidSource,
    /// A retained record has foreign custody or an invalid target set.
    #[error("source occurrence record is inconsistent")]
    InvalidRecord,
    /// Stable ordering, counts or continuation changed while reading the file.
    #[error("source occurrence indexed page is inconsistent")]
    InvalidPage,
    /// A selected occurrence has no matching current producer record.
    #[error("source occurrence provenance is unavailable")]
    ProvenanceMissing,
}

/// Reads all exact source occurrences under the existing immutable-reader and query limits.
///
/// Reads only indexed pages for the selected file. No name resolution, graph
/// hydration, whole-generation scan, candidate trimming or source-text IO occurs.
/// A complete successful enumeration can retain bounded, sampled or unknown targets.
///
/// # Errors
/// Rejects stale or foreign selectors, inconsistent records/pages, cancellation,
/// backend failures, missing producer custody and any work or output limit.
/// Exhaustion returns an error rather than an incomplete occurrence or candidate set.
pub fn read_source_occurrences<R: GenerationReader>(
    reader: &R,
    request: SourceOccurrencesReadRequest,
    context: &GenerationContext<'_>,
    budget: QueryBudget,
) -> Result<SourceOccurrencesReadResult, SourceOccurrencesReadError<R::Error>> {
    SourceOccurrencesReadRequest::validate_budget(budget)?;
    let started = Instant::now();
    let control = QueryControl::new(context.cancellation(), budget.max_duration());
    control.check()?;
    context.check()?;
    let metadata = reader.metadata();
    let stats = reader.stats();
    let source = &request.source;
    if metadata.repository() != source.repository() || metadata.generation() != source.generation()
    {
        return Err(QueryError::GenerationMismatch.into());
    }

    // Existing reader bounds stop allocation before a page or full provenance
    // record is materialized. Reserve its workspace separately from owned output.
    let workspace = budget.max_memory_bytes() / 2;
    if workspace < 1_024 {
        return Err(QueryError::PlanRejected {
            resource: QueryResource::MemoryBytes,
        }
        .into());
    }
    let backend_budget = GenerationBudget::new(
        context
            .budget()
            .limit(GenerationResource::Rows)
            .min(budget.max_rows().max(1))
            .min((workspace / 2_048).max(1)),
        context
            .budget()
            .limit(GenerationResource::SourceReferences)
            .min((workspace / 2_048).max(1)),
        context
            .budget()
            .limit(GenerationResource::TextBytes)
            .min((workspace / 256).max(1)),
    )
    .map_err(|_| QueryError::PlanRejected {
        resource: QueryResource::MemoryBytes,
    })?;
    // Encoded reader text has its own expansion allowance. Keep that component
    // below a quarter of the reserved workspace before any backend allocation.
    if backend_budget.limit(GenerationResource::EncodedTextBytes) > workspace / 4 {
        return Err(QueryError::PlanRejected {
            resource: QueryResource::MemoryBytes,
        }
        .into());
    }
    let backend = GenerationContext::new(context.cancellation(), backend_budget);
    let mut usage = SourceOccurrencesReadUsage {
        memory_upper_bytes: workspace,
        ..Default::default()
    };
    add_rows(&mut usage, 1, budget)?;
    let file = reader
        .file(source.span().file(), &backend)
        .map_err(SourceOccurrencesReadError::Backend)?
        .ok_or(SourceOccurrencesReadError::InvalidSource)?;
    control.check()?;
    let whole = file
        .evidence
        .source
        .as_ref()
        .ok_or(SourceOccurrencesReadError::InvalidSource)?;
    if file.id != source.span().file()
        || file.repository != source.repository()
        || file.generation != source.generation()
        || file.content_hash != source.content_hash()
        || source.span().end_byte() > file.byte_length
        || whole.repository() != source.repository()
        || whole.generation() != source.generation()
        || whole.span().file() != file.id
        || whole.content_hash() != file.content_hash
        || whole.span().start_byte() != 0
        || whole.span().end_byte() != file.byte_length
    {
        return Err(SourceOccurrencesReadError::InvalidSource);
    }
    charge(&mut usage, &file, budget, &control)?;
    let mut occurrences = Vec::new();
    if request.roles.as_ref().is_none_or(|roles| !roles.is_empty()) {
        let mut after = None;
        let mut scanned = 0_u64;
        let mut total = None;
        loop {
            control.check()?;
            context.check()?;
            if usage.rows >= budget.max_rows() {
                return Err(QueryError::BudgetExceeded {
                    resource: QueryResource::Rows,
                    limit: budget.max_rows(),
                }
                .into());
            }
            let page_limit = GenerationReadLimit::new(BACKEND_PAGE_ITEMS).map_err(|_| {
                QueryError::PlanRejected {
                    resource: QueryResource::Results,
                }
            })?;
            let mut selection = OccurrenceReadRequest::new(file.id, page_limit);
            if let Some(cursor) = after {
                selection = selection.with_after(cursor);
            }
            let remaining = remaining_context(context, backend_budget, usage.rows, budget)?;
            let page = reader
                .occurrences(&selection, &remaining)
                .map_err(SourceOccurrencesReadError::Backend)?;
            control.check()?;
            context.check()?;
            let complete = page.completeness() == ReadPageCompleteness::Complete;
            let count = checked_usize_to_u64(page.items().len())?;
            let next_scanned = checked_add(scanned, count, QueryResource::Rows, budget.max_rows())?;
            if page.total_available() > stats.occurrences()
                || total.is_some_and(|total| total != page.total_available())
                || count > u64::from(page_limit.get())
                || page.items().windows(2).any(|pair| pair[0].id >= pair[1].id)
                || after.is_some_and(|cursor| page.items().iter().any(|row| row.id <= cursor))
                || (complete
                    && (page.next_cursor().is_some() || next_scanned != page.total_available()))
                || (!complete
                    && (count != u64::from(page_limit.get())
                        || page.next_cursor() != page.items().last().map(|row| row.id)
                        || next_scanned >= page.total_available()))
            {
                return Err(SourceOccurrencesReadError::InvalidPage);
            }
            total = Some(page.total_available());
            add_rows(&mut usage, count + u64::from(!complete), budget)?;
            after = page.next_cursor();
            scanned = next_scanned;
            for record in page.into_items() {
                control.check()?;
                let physical = &record.source;
                if record.repository != source.repository()
                    || record.generation != source.generation()
                    || record.file != file.id
                    || physical.repository() != source.repository()
                    || physical.generation() != source.generation()
                    || physical.span().file() != file.id
                    || physical.content_hash() != file.content_hash
                    || physical.span().end_byte() > file.byte_length
                {
                    return Err(SourceOccurrencesReadError::InvalidRecord);
                }
                if let OccurrenceTarget::Candidates {
                    symbols,
                    total_count,
                    completeness,
                } = &record.target
                {
                    let count = checked_usize_to_u64(symbols.len())?;
                    add_rows(&mut usage, count, budget)?;
                    if symbols.windows(2).any(|pair| pair[0] >= pair[1])
                        || count > *total_count
                        || (*completeness == CoverageStatus::Complete && count != *total_count)
                    {
                        return Err(SourceOccurrencesReadError::InvalidRecord);
                    }
                }
                if physical.span() != source.span()
                    || request
                        .roles
                        .as_ref()
                        .is_some_and(|roles| !roles.contains(&record.role))
                {
                    continue;
                }
                usage.results = checked_add(
                    usage.results,
                    1,
                    QueryResource::Results,
                    budget.max_results(),
                )?;
                charge(&mut usage, &record, budget, &control)?;
                occurrences
                    .try_reserve(1)
                    .map_err(|_| QueryError::MemoryUnavailable)?;
                occurrences.push(record);
            }
            if complete {
                break;
            }
        }
    }

    let mut provenance = Vec::<OccurrenceProducer>::new();
    for occurrence in &occurrences {
        control.check()?;
        let position = match provenance.binary_search_by_key(&occurrence.provenance, |row| row.id) {
            Ok(_) => continue,
            Err(position) => position,
        };
        let remaining = remaining_context(context, backend_budget, usage.rows, budget)?;
        let record = reader
            .provenance(occurrence.provenance, &remaining)
            .map_err(SourceOccurrencesReadError::Backend)?
            .ok_or(SourceOccurrencesReadError::ProvenanceMissing)?;
        control.check()?;
        context.check()?;
        let evidence_rows = checked_usize_to_u64(record.input_sources.len())?
            .checked_add(checked_usize_to_u64(record.evidence_sources.len())?)
            .and_then(|rows| rows.checked_add(u64::try_from(record.derivation_parents.len()).ok()?))
            .and_then(|rows| rows.checked_add(1))
            .ok_or(QueryError::BudgetExceeded {
                resource: QueryResource::Rows,
                limit: budget.max_rows(),
            })?;
        add_rows(&mut usage, evidence_rows, budget)?;
        charge(&mut usage, &record, budget, &control)?;
        let identity =
            derive_provenance_record_id_with_checkpoint(&record, || control.check().is_ok());
        control.check()?;
        if record.id != occurrence.provenance
            || record.repository != source.repository()
            || record.generation != source.generation()
            || identity.ok() != Some(record.id)
        {
            return Err(SourceOccurrencesReadError::InvalidRecord);
        }
        let selected = OccurrenceProducer::from(&record);
        charge(&mut usage, &selected, budget, &control)?;
        provenance
            .try_reserve(1)
            .map_err(|_| QueryError::MemoryUnavailable)?;
        provenance.insert(position, selected);
    }
    control.check()?;
    context.check()?;
    if reader.metadata() != metadata || reader.stats() != stats {
        return Err(SourceOccurrencesReadError::InvalidPage);
    }
    usage.elapsed_micros =
        checked_u128_to_u64(started.elapsed().as_nanos().saturating_add(999) / 1_000);
    let result = SourceOccurrencesReadResult {
        source: request.source,
        occurrences,
        provenance,
        execution: ExecutionCompleteness::complete(),
        usage,
        trust: RepositoryDataTrust::UntrustedRepositoryData,
    };
    let result = finish_result(result, budget, &control)?;
    context.check()?;
    Ok(result)
}

fn finish_result(
    mut result: SourceOccurrencesReadResult,
    budget: QueryBudget,
    control: &QueryControl<'_>,
) -> Result<SourceOccurrencesReadResult, QueryError> {
    for (resource, observed, limit) in [
        (QueryResource::Rows, result.usage.rows, budget.max_rows()),
        (
            QueryResource::Results,
            result.usage.results,
            budget.max_results(),
        ),
        (
            QueryResource::SourceBytes,
            result.usage.source_bytes,
            budget.max_source_bytes(),
        ),
        (
            QueryResource::MemoryBytes,
            result.usage.memory_upper_bytes,
            budget.max_memory_bytes(),
        ),
    ] {
        if observed > limit {
            return Err(QueryError::BudgetExceeded { resource, limit });
        }
    }
    for _ in 0..8 {
        let bytes = serialized_size(&result, budget.max_json_bytes(), control).map_err(
            |error| match error {
                QueryError::BudgetExceeded {
                    resource: QueryResource::MemoryBytes,
                    ..
                } => QueryError::BudgetExceeded {
                    resource: QueryResource::JsonBytes,
                    limit: budget.max_json_bytes(),
                },
                error => error,
            },
        )?;
        if bytes > budget.max_tokens() {
            return Err(QueryError::BudgetExceeded {
                resource: QueryResource::Tokens,
                limit: budget.max_tokens(),
            });
        }
        if result.usage.json_bytes == bytes && result.usage.estimated_tokens == bytes {
            control.check()?;
            return Ok(result);
        }
        result.usage.json_bytes = bytes;
        result.usage.estimated_tokens = bytes;
    }
    Err(QueryError::ResultEncoding)
}

fn add_rows(
    usage: &mut SourceOccurrencesReadUsage,
    amount: u64,
    budget: QueryBudget,
) -> Result<(), QueryError> {
    usage.rows = checked_add(usage.rows, amount, QueryResource::Rows, budget.max_rows())?;
    Ok(())
}

fn remaining_context<'a>(
    context: &GenerationContext<'a>,
    limits: GenerationBudget,
    rows: u64,
    budget: QueryBudget,
) -> Result<GenerationContext<'a>, QueryError> {
    let remaining = budget
        .max_rows()
        .checked_sub(rows)
        .filter(|remaining| *remaining > 0)
        .ok_or(QueryError::BudgetExceeded {
            resource: QueryResource::Rows,
            limit: budget.max_rows(),
        })?;
    let limits = GenerationBudget::new(
        limits.limit(GenerationResource::Rows).min(remaining),
        limits.limit(GenerationResource::SourceReferences),
        limits.limit(GenerationResource::TextBytes),
    )
    .map_err(|_| QueryError::PlanRejected {
        resource: QueryResource::MemoryBytes,
    })?;
    Ok(GenerationContext::new(context.cancellation(), limits))
}

fn charge<T: Serialize>(
    usage: &mut SourceOccurrencesReadUsage,
    value: &T,
    budget: QueryBudget,
    control: &QueryControl<'_>,
) -> Result<(), QueryError> {
    let remaining = budget
        .max_memory_bytes()
        .saturating_sub(usage.memory_upper_bytes);
    let bytes = serialized_size(value, remaining, control)?;
    let bytes = bytes
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(u64::try_from(mem::size_of::<T>()).ok()?))
        .ok_or(QueryError::MemoryUnavailable)?;
    usage.memory_upper_bytes = checked_add(
        usage.memory_upper_bytes,
        bytes,
        QueryResource::MemoryBytes,
        budget.max_memory_bytes(),
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "source_occurrences/tests.rs"]
mod tests;
