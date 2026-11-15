//! Read written TypeScript object spreads through immutable file-extension pages.
//! Unrelated namespaces retain their cursor positions; missing indexed reads
//! never become global scans or invented empty complete results.

use std::{collections::BTreeSet, error::Error, time::Instant};

use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId};
use rootlight_ir::{
    AnalysisTier, EntityFlag, EntityKind, ProducerKind, SourceRef,
    TYPESCRIPT_OBJECT_SPREAD_NAMESPACE, TypeScriptObjectSpread,
    decode_typescript_object_spread_envelope, derive_provenance_record_id,
};
use rootlight_storage::{
    GenerationBudget, GenerationContext, GenerationControlError, GenerationReadLimit,
    GenerationReader, GenerationResource, ReadPageCompleteness,
};
use serde::Serialize;

use crate::model::{checked_add, checked_u128_to_u64, checked_usize_to_u64};
use crate::service::{QueryControl, serialized_size};
use crate::{QueryBudget, QueryError, QueryResource, RepositoryDataTrust};

/// A file selection pinned to one generation and exclusive extension cursor.
#[derive(Debug, Clone, Copy)]
pub struct TypeScriptObjectSpreadReadRequest {
    repository: RepositoryId,
    generation: GenerationId,
    file: FileId,
    after: Option<FactId>,
    limit: GenerationReadLimit,
}

impl TypeScriptObjectSpreadReadRequest {
    /// Selects an immutable file and bounded backend page size.
    #[must_use]
    pub const fn new(
        repository: RepositoryId,
        generation: GenerationId,
        file: FileId,
        limit: GenerationReadLimit,
    ) -> Self {
        Self {
            repository,
            generation,
            file,
            after: None,
            limit,
        }
    }

    /// Continues after an unfiltered extension cursor, including empty TypeScript object spread pages.
    #[must_use]
    pub const fn with_after(mut self, after: FactId) -> Self {
        self.after = Some(after);
        self
    }
}

/// A written spread with verified object, source and Parser ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeScriptObjectSpreadRecord {
    id: FactId,
    provenance: FactId,
    source: SourceRef,
    spread: TypeScriptObjectSpread,
}

impl TypeScriptObjectSpreadRecord {
    /// Returns the stored canonical spread fact identity.
    #[must_use]
    pub const fn id(&self) -> FactId {
        self.id
    }
    /// Returns the verified provenance record identity.
    #[must_use]
    pub const fn provenance(&self) -> FactId {
        self.provenance
    }
    /// Borrows the complete written spread source, including its ellipsis.
    #[must_use]
    pub const fn source(&self) -> &SourceRef {
        &self.source
    }
    /// Borrows the operand witness and explicit unexpanded-property state.
    #[must_use]
    pub const fn spread(&self) -> &TypeScriptObjectSpread {
        &self.spread
    }
}

/// Cooperative read/decode accounting, independent of process RSS measurement.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TypeScriptObjectSpreadReadUsage {
    /// File, extension, object and provenance rows inspected, including probes.
    pub rows: u64,
    /// Written spread records returned.
    pub results: u64,
    /// Total operand witness widths; this read does not load authored source text.
    pub source_bytes: u64,
    /// Conservative admitted backend, codec and response workspace.
    pub memory_upper_bytes: u64,
    /// Exact serialized page bytes, including these counters.
    pub json_bytes: u64,
    /// Conservative UTF-8-byte token bound for the complete page.
    pub estimated_tokens: u64,
    /// Elapsed work before final serialization accounting, rounded up to microseconds.
    pub elapsed_micros: u64,
}

/// One filtered TypeScript object spread result preserving unfiltered file-extension paging semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeScriptObjectSpreadPage {
    scope: &'static str,
    trust: RepositoryDataTrust,
    repository: RepositoryId,
    generation: GenerationId,
    file: FileId,
    requested_after: Option<FactId>,
    spreads: Vec<TypeScriptObjectSpreadRecord>,
    scanned_extensions: u64,
    total_extensions: u64,
    skipped_other_namespaces: u64,
    range_complete: bool,
    next_cursor: Option<FactId>,
    total_matching_spreads: Option<u64>,
    usage: TypeScriptObjectSpreadReadUsage,
}

impl TypeScriptObjectSpreadPage {
    /// Borrows spread records in stable persisted fact-ID order.
    #[must_use]
    pub fn spreads(&self) -> &[TypeScriptObjectSpreadRecord] {
        &self.spreads
    }
    /// Returns the exclusive unfiltered extension cursor.
    #[must_use]
    pub const fn next_cursor(&self) -> Option<FactId> {
        self.next_cursor
    }
    /// Reports exhaustion of this extension range, not complete language support.
    #[must_use]
    pub const fn range_complete(&self) -> bool {
        self.range_complete
    }
    /// Returns the selected total only when the first page exhausted the range.
    #[must_use]
    pub const fn total_matching_spreads(&self) -> Option<u64> {
        self.total_matching_spreads
    }
    /// Returns the total unfiltered extension rows for the selected file.
    #[must_use]
    pub const fn total_extensions(&self) -> u64 {
        self.total_extensions
    }
    /// Returns inspected extension rows, excluding the continuation probe.
    #[must_use]
    pub const fn scanned_extensions(&self) -> u64 {
        self.scanned_extensions
    }
    /// Identifies the bounded indexed-file scope.
    #[must_use]
    pub const fn scope(&self) -> &'static str {
        self.scope
    }
    /// Borrows observed cooperative work and output counters.
    #[must_use]
    pub const fn usage(&self) -> &TypeScriptObjectSpreadReadUsage {
        &self.usage
    }
}

/// Typed failures without exposing repository payloads in diagnostics.
#[derive(Debug, thiserror::Error)]
pub enum TypeScriptObjectSpreadReadError<E: Error + Send + Sync + 'static> {
    /// The immutable backend refused a read.
    #[error("TypeScript object spread generation read failed")]
    Backend(#[source] E),
    /// Existing query controls refused work or output.
    #[error(transparent)]
    Query(#[from] QueryError),
    /// Existing generation controls refused work.
    #[error(transparent)]
    Control(#[from] GenerationControlError),
    /// The selected file is absent, foreign, non-TypeScript or source-inconsistent.
    #[error("TypeScript object spread source file identity is inconsistent")]
    InvalidFile,
    /// A spread or retained native evidence record is inconsistent.
    #[error("TypeScript object spread identity or evidence is inconsistent")]
    InvalidRecord,
    /// Stable identities, totals or continuation semantics drifted.
    #[error("TypeScript object spread extension page is inconsistent")]
    InvalidPage,
    /// The backend cannot supply indexed extensions for this file.
    #[error(
        "indexed TypeScript object spread file reads are unsupported by this generation reader"
    )]
    IndexedFileReadUnsupported,
}

/// Reads a bounded indexed page of written TypeScript object spreads.
///
/// The selected file must have language `typescript`. Unrelated namespaces keep
/// their unfiltered cursor positions. Written spreads join the actual native
/// object Struct and its Parser provenance; copied properties and overwrite
/// behavior remain unexpanded. No occurrence or whole-generation scan is used.
///
/// # Errors
/// Rejects unsupported file indexing, stale selectors, foreign or malformed
/// records, invalid paging, cancellation and existing resource-limit refusals.
pub fn read_typescript_object_spread_page<R: GenerationReader>(
    reader: &R,
    request: TypeScriptObjectSpreadReadRequest,
    context: &GenerationContext<'_>,
    budget: QueryBudget,
) -> Result<TypeScriptObjectSpreadPage, TypeScriptObjectSpreadReadError<R::Error>> {
    budget.validate()?;
    let started = Instant::now();
    let control = QueryControl::new(context.cancellation(), budget.max_duration());
    control.check()?;
    context.check()?;
    let metadata = reader.metadata();
    let stats = reader.stats();
    if metadata.repository() != request.repository || metadata.generation() != request.generation {
        return Err(QueryError::GenerationMismatch.into());
    }
    // Canonical decoding and object joins allocate bounded identity temporaries.
    // Constrain backend materialization before those additional copies exist.
    let text_limit = (budget.max_memory_bytes() / 64).max(1);
    let backend_budget = GenerationBudget::new(
        context
            .budget()
            .limit(GenerationResource::Rows)
            .min(budget.max_rows())
            .min((text_limit / 64).max(1)),
        context
            .budget()
            .limit(GenerationResource::SourceReferences)
            .min((text_limit / 128).max(1)),
        context
            .budget()
            .limit(GenerationResource::TextBytes)
            .min(text_limit),
    )
    .map_err(|_| QueryError::PlanRejected {
        resource: QueryResource::MemoryBytes,
    })?;
    let backend = GenerationContext::new(context.cancellation(), backend_budget);
    let mut usage = TypeScriptObjectSpreadReadUsage::default();
    usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
    let file = reader
        .file(request.file, &backend)
        .map_err(TypeScriptObjectSpreadReadError::Backend)?
        .ok_or(TypeScriptObjectSpreadReadError::InvalidFile)?;
    control.check()?;
    let file_source = file
        .evidence
        .source
        .as_ref()
        .ok_or(TypeScriptObjectSpreadReadError::InvalidFile)?;
    if file.id != request.file
        || file.language != "typescript"
        || file.repository != request.repository
        || file.generation != request.generation
        || file_source.repository() != request.repository
        || file_source.generation() != request.generation
        || file_source.span().file() != request.file
        || file_source.span().start_byte() != 0
        || file_source.span().end_byte() != file.byte_length
        || file_source.content_hash() != file.content_hash
    {
        return Err(TypeScriptObjectSpreadReadError::InvalidFile);
    }
    let file_bytes = serialized_size(&file, text_limit, &control)?;
    usage.memory_upper_bytes = checked_add(
        usage.memory_upper_bytes,
        file_bytes
            .checked_mul(2)
            .ok_or(QueryError::MemoryUnavailable)?,
        QueryResource::MemoryBytes,
        budget.max_memory_bytes(),
    )?;
    let raw = reader.extensions_for_file(request.file, request.after, request.limit, &backend);
    control.check()?;
    context.check()?;
    let raw = raw
        .map_err(TypeScriptObjectSpreadReadError::Backend)?
        .ok_or(TypeScriptObjectSpreadReadError::IndexedFileReadUnsupported)?;
    if raw.total_available() > stats.extensions()
        || raw.items().len() > usize::from(request.limit.get())
        || raw.items().windows(2).any(|pair| pair[0].id >= pair[1].id)
        || request
            .after
            .is_some_and(|after| raw.items().iter().any(|record| record.id <= after))
        || (raw.completeness() == ReadPageCompleteness::Complete
            && (raw.next_cursor().is_some()
                || (request.after.is_none()
                    && u64::try_from(raw.items().len()).ok() != Some(raw.total_available()))))
        || (raw.completeness() == ReadPageCompleteness::Truncated
            && (raw.items().is_empty()
                || raw.next_cursor() != raw.items().last().map(|record| record.id)))
    {
        return Err(TypeScriptObjectSpreadReadError::InvalidPage);
    }
    let encoded = serialized_size(&raw.items(), text_limit, &control)?;
    usage.memory_upper_bytes = checked_add(
        usage.memory_upper_bytes,
        encoded
            .checked_mul(64)
            .ok_or(QueryError::MemoryUnavailable)?,
        QueryResource::MemoryBytes,
        budget.max_memory_bytes(),
    )?;
    let scanned_extensions = checked_usize_to_u64(raw.items().len())?;
    usage.rows = checked_add(
        usage.rows,
        scanned_extensions + u64::from(raw.next_cursor().is_some()),
        QueryResource::Rows,
        budget.max_rows(),
    )?;
    let mut provenance = BTreeSet::new();
    let mut sites = BTreeSet::new();
    let mut spreads = Vec::new();
    let mut skipped_other_namespaces = 0;
    for envelope in raw.items() {
        control.check()?;
        context.check()?;
        let source = envelope
            .evidence
            .source
            .as_ref()
            .ok_or(TypeScriptObjectSpreadReadError::InvalidRecord)?;
        if envelope.repository != request.repository
            || envelope.generation != request.generation
            || source.repository() != request.repository
            || source.generation() != request.generation
            || source.span().file() != request.file
            || source.content_hash() != file.content_hash
            || source.span().end_byte() > file.byte_length
        {
            return Err(TypeScriptObjectSpreadReadError::InvalidRecord);
        }
        if envelope.namespace != TYPESCRIPT_OBJECT_SPREAD_NAMESPACE {
            skipped_other_namespaces += 1;
            continue;
        }
        let spread = decode_typescript_object_spread_envelope(envelope)
            .map_err(|_| TypeScriptObjectSpreadReadError::InvalidRecord)?;
        control.check()?;
        if !sites.insert(source.span()) {
            return Err(TypeScriptObjectSpreadReadError::InvalidRecord);
        }
        usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
        let object = reader
            .entity(spread.object, &backend)
            .map_err(TypeScriptObjectSpreadReadError::Backend)?
            .ok_or(TypeScriptObjectSpreadReadError::InvalidRecord)?;
        control.check()?;
        let object_source = object
            .evidence
            .source
            .as_ref()
            .ok_or(TypeScriptObjectSpreadReadError::InvalidRecord)?;
        if object.id != spread.object
            || object.kind != EntityKind::Struct
            || object.repository != request.repository
            || object.generation != request.generation
            || object.language != "typescript"
            || object.tier != AnalysisTier::TierD
            || object.canonical_name != "<object-literal>"
            || !object.flags.contains(&EntityFlag::Synthetic)
            || object.provenance != envelope.provenance
            || object_source.repository() != request.repository
            || object_source.generation() != request.generation
            || object_source.content_hash() != file.content_hash
            || object_source.span().file() != request.file
            || object_source.span().end_byte() > file.byte_length
            || object_source.span().start_byte() >= source.span().start_byte()
            || object_source.span().end_byte() <= source.span().end_byte()
        {
            return Err(TypeScriptObjectSpreadReadError::InvalidRecord);
        }
        let bytes = serialized_size(&object, text_limit, &control)?;
        usage.memory_upper_bytes = checked_add(
            usage.memory_upper_bytes,
            bytes.checked_mul(2).ok_or(QueryError::MemoryUnavailable)?,
            QueryResource::MemoryBytes,
            budget.max_memory_bytes(),
        )?;
        if provenance.insert(envelope.provenance) {
            usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
            let record = reader
                .provenance(envelope.provenance, &backend)
                .map_err(TypeScriptObjectSpreadReadError::Backend)?
                .ok_or(TypeScriptObjectSpreadReadError::InvalidRecord)?;
            control.check()?;
            if record.id != envelope.provenance
                || record.repository != request.repository
                || record.generation != request.generation
                || derive_provenance_record_id(&record).ok() != Some(record.id)
                || record.producer_kind != ProducerKind::Parser
                || record.language != "typescript"
                || record.tier != AnalysisTier::TierD
                || !record
                    .input_sources
                    .iter()
                    .any(|input| input == file_source)
            {
                return Err(TypeScriptObjectSpreadReadError::InvalidRecord);
            }
            let bytes = serialized_size(&record, text_limit, &control)?;
            usage.memory_upper_bytes = checked_add(
                usage.memory_upper_bytes,
                bytes.checked_mul(2).ok_or(QueryError::MemoryUnavailable)?,
                QueryResource::MemoryBytes,
                budget.max_memory_bytes(),
            )?;
        }
        usage.results = checked_add(
            usage.results,
            1,
            QueryResource::Results,
            budget.max_results(),
        )?;
        usage.source_bytes = checked_add(
            usage.source_bytes,
            spread.operand.end_byte() - spread.operand.start_byte(),
            QueryResource::SourceBytes,
            budget.max_source_bytes(),
        )?;
        spreads
            .try_reserve(1)
            .map_err(|_| QueryError::MemoryUnavailable)?;
        spreads.push(TypeScriptObjectSpreadRecord {
            id: envelope.id,
            provenance: envelope.provenance,
            source: source.clone(),
            spread,
        });
    }
    if reader.metadata() != metadata || reader.stats() != stats {
        return Err(TypeScriptObjectSpreadReadError::InvalidPage);
    }
    let range_complete = raw.completeness() == ReadPageCompleteness::Complete;
    usage.elapsed_micros =
        checked_u128_to_u64(started.elapsed().as_nanos().saturating_add(999) / 1000);
    let mut result = TypeScriptObjectSpreadPage {
        scope: "file_extensions",
        trust: RepositoryDataTrust::UntrustedRepositoryData,
        repository: request.repository,
        generation: request.generation,
        file: request.file,
        requested_after: request.after,
        spreads,
        scanned_extensions,
        total_extensions: raw.total_available(),
        skipped_other_namespaces,
        range_complete,
        next_cursor: raw.next_cursor(),
        total_matching_spreads: if request.after.is_none() && range_complete {
            Some(usage.results)
        } else {
            None
        },
        usage,
    };
    for _ in 0..8 {
        let bytes = serialized_size(&result, budget.max_json_bytes(), &control).map_err(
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
            }
            .into());
        }
        if result.usage.json_bytes == bytes && result.usage.estimated_tokens == bytes {
            context.check()?;
            return Ok(result);
        }
        result.usage.json_bytes = bytes;
        result.usage.estimated_tokens = bytes;
    }
    Err(QueryError::ResultEncoding.into())
}

#[cfg(test)]
#[path = "typescript_object_spread/tests.rs"]
mod tests;
