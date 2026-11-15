//! Read source-owned TypeScript object key expressions from immutable file pages.
//! Unrelated namespaces retain their cursor positions; missing indexed reads
//! never become global scans or invented empty complete results.

use std::{collections::BTreeSet, error::Error, time::Instant};

use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId};
use rootlight_ir::{
    AnalysisTier, ContainerRef, EntityFlag, EntityKind, EvidenceKind, FileRecord, OccurrenceRecord,
    OccurrenceRole, OccurrenceTarget, ProducerKind, RelationEndpoint, RelationPredicate, SourceRef,
    TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE, TypeScriptObjectKeyExpression,
    TypeScriptObjectKeyValue, decode_typescript_object_key_expression_envelope,
    derive_provenance_record_id,
};
use rootlight_storage::{
    GenerationBudget, GenerationContext, GenerationControlError, GenerationReadLimit,
    GenerationReader, GenerationResource, OccurrenceReadRequest, ReadPageCompleteness,
    RelationReadDirection, RelationReadRequest,
};
use serde::Serialize;

use crate::model::{checked_add, checked_u128_to_u64, checked_usize_to_u64};
use crate::service::{QueryControl, serialized_size};
use crate::{QueryBudget, QueryError, QueryResource, RepositoryDataTrust};

/// A file selection pinned to one generation and exclusive extension cursor.
#[derive(Debug, Clone, Copy)]
pub struct TypeScriptObjectKeyExpressionReadRequest {
    repository: RepositoryId,
    generation: GenerationId,
    file: FileId,
    after: Option<FactId>,
    limit: GenerationReadLimit,
}

impl TypeScriptObjectKeyExpressionReadRequest {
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

    /// Continues after an unfiltered extension cursor, including empty TypeScript object key expression pages.
    #[must_use]
    pub const fn with_after(mut self, after: FactId) -> Self {
        self.after = Some(after);
        self
    }
}

/// A written key expression with verified source, Field and Parser ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeScriptObjectKeyExpressionRecord {
    id: FactId,
    provenance: FactId,
    source: SourceRef,
    expression: TypeScriptObjectKeyExpression,
}

impl TypeScriptObjectKeyExpressionRecord {
    /// Returns the stored canonical expression fact identity.
    #[must_use]
    pub const fn id(&self) -> FactId {
        self.id
    }
    /// Returns the verified provenance record identity.
    #[must_use]
    pub const fn provenance(&self) -> FactId {
        self.provenance
    }
    /// Borrows the complete written Field source; no filesystem read is performed.
    #[must_use]
    pub const fn source(&self) -> &SourceRef {
        &self.source
    }
    /// Borrows the key expression and its explicit unevaluated value state.
    #[must_use]
    pub const fn expression(&self) -> &TypeScriptObjectKeyExpression {
        &self.expression
    }
}

/// Cooperative read/decode accounting, independent of process RSS measurement.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TypeScriptObjectKeyExpressionReadUsage {
    /// File, extension, entity and provenance rows inspected, including probes.
    pub rows: u64,
    /// Indexed receiver binding edges inspected for runtime-dependent operations.
    pub edges: u64,
    /// Source-expression records returned.
    pub results: u64,
    /// Total byte widths of returned expression spans, without reading source text.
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

/// One filtered TypeScript object key expression result preserving unfiltered file-extension paging semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeScriptObjectKeyExpressionPage {
    scope: &'static str,
    trust: RepositoryDataTrust,
    repository: RepositoryId,
    generation: GenerationId,
    file: FileId,
    requested_after: Option<FactId>,
    expressions: Vec<TypeScriptObjectKeyExpressionRecord>,
    scanned_extensions: u64,
    total_extensions: u64,
    skipped_other_namespaces: u64,
    range_complete: bool,
    next_cursor: Option<FactId>,
    total_matching_expressions: Option<u64>,
    usage: TypeScriptObjectKeyExpressionReadUsage,
}

impl TypeScriptObjectKeyExpressionPage {
    /// Borrows key-expression records in stable persisted fact-ID order.
    #[must_use]
    pub fn expressions(&self) -> &[TypeScriptObjectKeyExpressionRecord] {
        &self.expressions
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
    pub const fn total_matching_expressions(&self) -> Option<u64> {
        self.total_matching_expressions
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
    pub const fn usage(&self) -> &TypeScriptObjectKeyExpressionReadUsage {
        &self.usage
    }
}

/// Typed failures without exposing repository payloads in diagnostics.
#[derive(Debug, thiserror::Error)]
pub enum TypeScriptObjectKeyExpressionReadError<E: Error + Send + Sync + 'static> {
    /// The immutable backend refused a read.
    #[error("TypeScript object key expression generation read failed")]
    Backend(#[source] E),
    /// Existing query controls refused work or output.
    #[error(transparent)]
    Query(#[from] QueryError),
    /// Existing generation controls refused work.
    #[error(transparent)]
    Control(#[from] GenerationControlError),
    /// The selected file is absent, foreign, non-TypeScript or source-inconsistent.
    #[error("TypeScript object key expression source file identity is inconsistent")]
    InvalidFile,
    /// An expression or retained native evidence record is inconsistent.
    #[error("TypeScript object key expression identity or evidence is inconsistent")]
    InvalidRecord,
    /// Stable identities, totals or continuation semantics drifted.
    #[error("TypeScript object key expression extension page is inconsistent")]
    InvalidPage,
    /// The backend cannot supply indexed extensions for this file.
    #[error(
        "indexed TypeScript object key expression file reads are unsupported by this generation reader"
    )]
    IndexedFileReadUnsupported,
}

/// Reads a bounded indexed page of source-owned TypeScript key expressions.
///
/// The selected file must have language `typescript`. Other namespaces preserve
/// their unfiltered cursor positions. Canonical expressions join the retained
/// native Field, object owner and Parser provenance. The returned source spans
/// expose written syntax only; no key identity or runtime value is inferred.
///
/// # Errors
/// Rejects unsupported file indexing, stale selectors, foreign or malformed
/// records, invalid paging, cancellation and existing resource-limit refusals.
pub fn read_typescript_object_key_expression_page<R: GenerationReader>(
    reader: &R,
    request: TypeScriptObjectKeyExpressionReadRequest,
    context: &GenerationContext<'_>,
    budget: QueryBudget,
) -> Result<TypeScriptObjectKeyExpressionPage, TypeScriptObjectKeyExpressionReadError<R::Error>> {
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
    // Canonical decoding and native evidence joins allocate bounded temporaries.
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
    let mut usage = TypeScriptObjectKeyExpressionReadUsage::default();
    usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
    let file = reader
        .file(request.file, &backend)
        .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?
        .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidFile)?;
    control.check()?;
    let file_source = file
        .evidence
        .source
        .as_ref()
        .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidFile)?;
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
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidFile);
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
        .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?
        .ok_or(TypeScriptObjectKeyExpressionReadError::IndexedFileReadUnsupported)?;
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
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidPage);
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
    let mut fields = BTreeSet::new();
    let mut expressions = Vec::new();
    let mut runtime_occurrences = None;
    let mut skipped_other_namespaces = 0;
    for envelope in raw.items() {
        control.check()?;
        context.check()?;
        let source = envelope
            .evidence
            .source
            .as_ref()
            .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
        if envelope.repository != request.repository
            || envelope.generation != request.generation
            || source.repository() != request.repository
            || source.generation() != request.generation
            || source.span().file() != request.file
            || source.content_hash() != file.content_hash
            || source.span().end_byte() > file.byte_length
        {
            return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
        }
        if envelope.namespace != TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE {
            skipped_other_namespaces += 1;
            continue;
        }
        let expression = decode_typescript_object_key_expression_envelope(envelope)
            .map_err(|_| TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
        control.check()?;
        if !fields.insert(expression.field) {
            return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
        }
        usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
        let field = reader
            .entity(expression.field, &backend)
            .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?
            .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
        control.check()?;
        let Some(ContainerRef::Entity(owner_id)) = field.container else {
            return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
        };
        if field.id != expression.field
            || field.repository != request.repository
            || field.generation != request.generation
            || field.kind != EntityKind::Field
            || field.language != "typescript"
            || field.tier != AnalysisTier::TierD
            || field.provenance != envelope.provenance
            || field.evidence.source.as_ref() != Some(source)
        {
            return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
        }
        usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
        let owner = reader
            .entity(owner_id, &backend)
            .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?
            .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
        control.check()?;
        let owner_source = owner
            .evidence
            .source
            .as_ref()
            .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
        if owner.id != owner_id
            || owner.repository != request.repository
            || owner.generation != request.generation
            || owner.kind != EntityKind::Struct
            || owner.language != "typescript"
            || owner.tier != AnalysisTier::TierD
            || owner.canonical_name != "<object-literal>"
            || !owner.flags.contains(&EntityFlag::Synthetic)
            || owner.provenance != envelope.provenance
            || owner_source.repository() != request.repository
            || owner_source.generation() != request.generation
            || owner_source.content_hash() != file.content_hash
            || owner_source.span().file() != request.file
            || owner_source.span().end_byte() > file.byte_length
            || owner_source.span().start_byte() >= source.span().start_byte()
            || owner_source.span().end_byte() <= source.span().end_byte()
        {
            return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
        }
        for bytes in [
            serialized_size(&field, text_limit, &control)?,
            serialized_size(&owner, text_limit, &control)?,
        ] {
            usage.memory_upper_bytes = checked_add(
                usage.memory_upper_bytes,
                bytes.checked_mul(2).ok_or(QueryError::MemoryUnavailable)?,
                QueryResource::MemoryBytes,
                budget.max_memory_bytes(),
            )?;
        }
        if provenance.insert(envelope.provenance) {
            usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
            let record = reader
                .provenance(envelope.provenance, &backend)
                .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?
                .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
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
                return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
            }
            let bytes = serialized_size(&record, text_limit, &control)?;
            usage.memory_upper_bytes = checked_add(
                usage.memory_upper_bytes,
                bytes.checked_mul(2).ok_or(QueryError::MemoryUnavailable)?,
                QueryResource::MemoryBytes,
                budget.max_memory_bytes(),
            )?;
        }
        if matches!(
            expression.value,
            TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. }
        ) {
            if runtime_occurrences.is_none() {
                runtime_occurrences = Some(read_runtime_occurrences(
                    reader, &file, &backend, &control, budget, &mut usage,
                )?);
            }
            validate_runtime_binding(
                reader,
                &file,
                &expression,
                envelope.provenance,
                source,
                runtime_occurrences.as_deref().unwrap_or_default(),
                &backend,
                &control,
                budget,
                &mut usage,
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
            expression.expression.end_byte() - expression.expression.start_byte(),
            QueryResource::SourceBytes,
            budget.max_source_bytes(),
        )?;
        expressions
            .try_reserve(1)
            .map_err(|_| QueryError::MemoryUnavailable)?;
        expressions.push(TypeScriptObjectKeyExpressionRecord {
            id: envelope.id,
            provenance: envelope.provenance,
            source: source.clone(),
            expression,
        });
    }
    if reader.metadata() != metadata || reader.stats() != stats {
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidPage);
    }
    let range_complete = raw.completeness() == ReadPageCompleteness::Complete;
    usage.elapsed_micros =
        checked_u128_to_u64(started.elapsed().as_nanos().saturating_add(999) / 1000);
    let mut result = TypeScriptObjectKeyExpressionPage {
        scope: "file_extensions",
        trust: RepositoryDataTrust::UntrustedRepositoryData,
        repository: request.repository,
        generation: request.generation,
        file: request.file,
        requested_after: request.after,
        expressions,
        scanned_extensions,
        total_extensions: raw.total_available(),
        skipped_other_namespaces,
        range_complete,
        next_cursor: raw.next_cursor(),
        total_matching_expressions: if request.after.is_none() && range_complete {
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

fn read_runtime_occurrences<R: GenerationReader>(
    reader: &R,
    file: &FileRecord,
    context: &GenerationContext<'_>,
    control: &QueryControl<'_>,
    budget: QueryBudget,
    usage: &mut TypeScriptObjectKeyExpressionReadUsage,
) -> Result<Vec<OccurrenceRecord>, TypeScriptObjectKeyExpressionReadError<R::Error>> {
    let mut values = Vec::new();
    let mut after = None;
    let mut total = None;
    let limit = GenerationReadLimit::default();
    loop {
        control.check()?;
        context.check()?;
        let request = OccurrenceReadRequest::new(file.id, limit);
        let request = after.map_or(request, |cursor| request.with_after(cursor));
        let page = reader
            .occurrences(&request, context)
            .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?;
        control.check()?;
        if page.total_available() > reader.stats().occurrences()
            || total.is_some_and(|total| total != page.total_available())
            || page.items().len() > usize::from(limit.get())
            || page.items().windows(2).any(|pair| pair[0].id >= pair[1].id)
            || after.is_some_and(|after| page.items().iter().any(|site| site.id <= after))
            || (page.completeness() == ReadPageCompleteness::Complete
                && page.next_cursor().is_some())
            || (page.completeness() == ReadPageCompleteness::Truncated
                && (page.items().is_empty()
                    || page.next_cursor() != page.items().last().map(|site| site.id)))
        {
            return Err(TypeScriptObjectKeyExpressionReadError::InvalidPage);
        }
        total = Some(page.total_available());
        usage.rows = checked_add(
            usage.rows,
            checked_usize_to_u64(page.items().len())? + u64::from(page.next_cursor().is_some()),
            QueryResource::Rows,
            budget.max_rows(),
        )?;
        let bytes = serialized_size(&page.items(), budget.max_memory_bytes() / 64, control)?;
        usage.memory_upper_bytes = checked_add(
            usage.memory_upper_bytes,
            bytes.checked_mul(16).ok_or(QueryError::MemoryUnavailable)?,
            QueryResource::MemoryBytes,
            budget.max_memory_bytes(),
        )?;
        for site in page.items() {
            control.check()?;
            if site.repository != file.repository
                || site.generation != file.generation
                || site.file != file.id
                || site.source.repository() != file.repository
                || site.source.generation() != file.generation
                || site.source.span().file() != file.id
                || site.source.content_hash() != file.content_hash
                || site.source.span().end_byte() > file.byte_length
            {
                return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
            }
        }
        values
            .try_reserve_exact(page.items().len())
            .map_err(|_| QueryError::MemoryUnavailable)?;
        values.extend_from_slice(page.items());
        if page.completeness() == ReadPageCompleteness::Complete {
            if checked_usize_to_u64(values.len())? != page.total_available() {
                return Err(TypeScriptObjectKeyExpressionReadError::InvalidPage);
            }
            return Ok(values);
        }
        after = page.next_cursor();
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "one runtime witness shares the bounded page controls and occurrence census"
)]
fn validate_runtime_binding<R: GenerationReader>(
    reader: &R,
    file: &FileRecord,
    proof: &TypeScriptObjectKeyExpression,
    parser: FactId,
    full: &SourceRef,
    sites: &[OccurrenceRecord],
    context: &GenerationContext<'_>,
    control: &QueryControl<'_>,
    budget: QueryBudget,
    usage: &mut TypeScriptObjectKeyExpressionReadUsage,
) -> Result<(), TypeScriptObjectKeyExpressionReadError<R::Error>> {
    let TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
        parameter: parameter_id,
        receiver,
        ..
    } = proof.value
    else {
        return Ok(());
    };
    usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
    let parameter = reader
        .entity(parameter_id, context)
        .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?
        .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    control.check()?;
    let Some(ContainerRef::Entity(function_id)) = parameter.container else {
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
    };
    usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
    let function = reader
        .entity(function_id, context)
        .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?
        .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    control.check()?;
    usage.rows = checked_add(usage.rows, 1, QueryResource::Rows, budget.max_rows())?;
    let producer = reader
        .provenance(parameter.provenance, context)
        .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?
        .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    control.check()?;
    let native =
        producer.producer_kind == ProducerKind::Parser && producer.tier == AnalysisTier::TierD;
    let project =
        producer.producer_kind == ProducerKind::Derivation && producer.tier == AnalysisTier::TierB;
    let parameter_source = parameter
        .evidence
        .source
        .as_ref()
        .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    let function_source = function
        .evidence
        .source
        .as_ref()
        .ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    if (!native && !project)
        || parameter.id != parameter_id
        || parameter.kind != EntityKind::Parameter
        || parameter.language != "typescript"
        || parameter.repository != file.repository
        || parameter.generation != file.generation
        || parameter.tier != producer.tier
        || function.id != function_id
        || function.kind != EntityKind::Function
        || function.language != "typescript"
        || function.repository != file.repository
        || function.generation != file.generation
        || function.provenance != producer.id
        || parameter.provenance != producer.id
        || producer.repository != file.repository
        || producer.generation != file.generation
        || producer.language != "typescript"
        || (native && producer.id != parser)
        || derive_provenance_record_id(&producer).ok() != Some(producer.id)
        || !source_contains(function_source, parameter_source)
        || !source_contains(function_source, full)
        || !producer
            .input_sources
            .iter()
            .any(|input| source_contains(input, full))
    {
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
    }
    let mut field_definition = None;
    let mut function_definition = None;
    let mut definition = None;
    let mut reference = None;
    for site in sites {
        control.check()?;
        context.check()?;
        let selected = if site.role == OccurrenceRole::Definition {
            match site.target {
                OccurrenceTarget::Resolved { symbol } if symbol == proof.field => {
                    Some(&mut field_definition)
                }
                OccurrenceTarget::Resolved { symbol } if symbol == function.id => {
                    Some(&mut function_definition)
                }
                OccurrenceTarget::Resolved { symbol } if symbol == parameter.id => {
                    Some(&mut definition)
                }
                _ => None,
            }
        } else if site.role == OccurrenceRole::Reference && site.source.span() == receiver {
            Some(&mut reference)
        } else {
            None
        };
        if let Some(selected) = selected
            && selected.replace(site).is_some()
        {
            return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
        }
    }
    let field_definition =
        field_definition.ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    let function_definition =
        function_definition.ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    let definition = definition.ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    let reference = reference.ok_or(TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    // Project name Definitions carry their own source; native Definitions carry
    // the complete declaration. Both still join the same retained Function.
    if field_definition.source.span() != proof.bracketed_name
        || field_definition.evidence.source.as_ref() != Some(full)
        || field_definition.provenance != parser
        || !matches!(
            field_definition.syntax_kind.as_str(),
            "typescript.source_object_computed_field.definition"
                | "typescript.source_object_computed_literal_field.definition"
        )
        || function_definition.provenance != producer.id
        || function_definition.syntax_kind != "typescript.identifier.definition"
        || function_definition.evidence.source.as_ref()
            != Some(if native {
                function_source
            } else {
                &function_definition.source
            })
        || !source_contains(function_source, &function_definition.source)
    {
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
    }
    let expected_confidence = if native { 900 } else { 850 };
    if definition.enclosing != Some(if native { function.id } else { parameter.id })
        || definition.provenance != parameter.provenance
        || definition.syntax_kind != "typescript.identifier.definition"
        || definition.evidence.source.as_ref() != Some(parameter_source)
        || !source_contains(parameter_source, &definition.source)
        || reference.syntax_kind != "typescript.identifier.reference"
        || reference.provenance != producer.id
        || reference.enclosing != Some(function.id)
        || reference.target
            != (OccurrenceTarget::Resolved {
                symbol: parameter.id,
            })
        || reference.confidence.get() != expected_confidence
        || reference.syntactic_text_hash != definition.syntactic_text_hash
        || reference.source.content_hash() != file.content_hash
        || reference
            .evidence
            .source
            .as_ref()
            .is_none_or(|source| !same_source(source, &reference.source))
        || rootlight_ir::derive_occurrence_record_id(reference).ok() != Some(reference.id)
    {
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
    }
    let request = RelationReadRequest::new(
        RelationEndpoint::Occurrence(reference.id),
        RelationReadDirection::Outgoing,
        GenerationReadLimit::new(2)
            .map_err(|_| TypeScriptObjectKeyExpressionReadError::InvalidRecord)?,
    )
    .with_predicates(vec![RelationPredicate::RefersTo])
    .map_err(|_| TypeScriptObjectKeyExpressionReadError::InvalidRecord)?;
    let edges = reader
        .relations(&request, context)
        .map_err(TypeScriptObjectKeyExpressionReadError::Backend)?;
    control.check()?;
    usage.rows = checked_add(
        usage.rows,
        checked_usize_to_u64(edges.items().len())? + u64::from(edges.next_cursor().is_some()),
        QueryResource::Rows,
        budget.max_rows(),
    )?;
    usage.edges = checked_add(
        usage.edges,
        checked_usize_to_u64(edges.items().len())?,
        QueryResource::Edges,
        budget.max_edges(),
    )?;
    let [edge] = edges.items() else {
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
    };
    if edges.completeness() != ReadPageCompleteness::Complete
        || edges.next_cursor().is_some()
        || edges.total_available() != 1
        || edge.repository != file.repository
        || edge.generation != file.generation
        || edge.subject != RelationEndpoint::Occurrence(reference.id)
        || edge.predicate != RelationPredicate::RefersTo
        || edge.object != RelationEndpoint::Entity(parameter.id)
        || edge.provenance != producer.id
        || edge.confidence != reference.confidence
        || edge.evidence_kind != EvidenceKind::Derived
        || !edge.evidence.derivation.is_empty()
        || edge
            .evidence
            .source
            .as_ref()
            .is_none_or(|source| !same_source(source, &reference.source))
        || rootlight_ir::derive_relation_record_id(edge).ok() != Some(edge.id)
    {
        return Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord);
    }
    for bytes in [
        serialized_size(&parameter, budget.max_memory_bytes() / 64, control)?,
        serialized_size(&function, budget.max_memory_bytes() / 64, control)?,
        serialized_size(&producer, budget.max_memory_bytes() / 64, control)?,
        serialized_size(&edges.items(), budget.max_memory_bytes() / 64, control)?,
    ] {
        usage.memory_upper_bytes = checked_add(
            usage.memory_upper_bytes,
            bytes.checked_mul(8).ok_or(QueryError::MemoryUnavailable)?,
            QueryResource::MemoryBytes,
            budget.max_memory_bytes(),
        )?;
    }
    context.check()?;
    Ok(())
}

fn same_source(left: &SourceRef, right: &SourceRef) -> bool {
    left.repository() == right.repository()
        && left.generation() == right.generation()
        && left.content_hash() == right.content_hash()
        && left.span() == right.span()
}

fn source_contains(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().start_byte() < inner.span().end_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
}

#[cfg(test)]
#[path = "typescript_object_key_expression/tests.rs"]
mod tests;
