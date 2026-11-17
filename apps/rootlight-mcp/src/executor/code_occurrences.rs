//! Complete exact-field occurrence evidence over the ordinary typed daemon port.
//! No locate/search fallback or candidate shaping is allowed; final JSON limits
//! apply to the intact proof after rich internal transport admission.

use super::*;
use rootlight_mcp_contract::code_occurrences as contract;

/// Exact immutable source query with an optional canonical closed role union.
#[derive(Debug, Clone)]
pub struct CodeOccurrencesPortRequest {
    source: client::SourceReference,
    roles: Option<Vec<client::OccurrenceRole>>,
}

impl CodeOccurrencesPortRequest {
    /// Returns the exact repository, generation, file, hash and byte field.
    #[must_use]
    pub fn source(&self) -> &client::SourceReference {
        &self.source
    }
    /// Returns the role union; None and an empty union remain distinct.
    #[must_use]
    pub fn roles(&self) -> Option<&[client::OccurrenceRole]> {
        self.roles.as_deref()
    }
}

pub(super) async fn execute<P: FirstSliceClientPort>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    invalid_arguments: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError> {
    let input: contract::CodeOccurrencesInput =
        decode_input(arguments).map_err(|_| ToolExecutionError::new(invalid_arguments.clone()))?;
    if !input.is_valid() {
        return Err(ToolExecutionError::new(invalid_arguments.clone()));
    }
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let source = &input.source;
    let lines = source
        .line_hint()
        .map(|hint| hint.start_line()..=hint.end_line());
    let source = client::SourceReference::new(
        source.repository(),
        source.generation(),
        source.span().file(),
        source.span().start_byte()..source.span().end_byte(),
        source.content_hash(),
        lines,
    )
    .map_err(|_| ToolExecutionError::new(invalid_arguments.clone()))?;
    let roles = input.roles.as_ref().map(|roles| {
        let mut mapped = roles.iter().copied().map(client_role).collect::<Vec<_>>();
        mapped.sort_unstable();
        mapped
    });
    let started_at = prepare_port(&port, &cancellation).await?;
    let options = budget.projected_response_options()?;
    let response = await_port(
        port.code_occurrences(
            CodeOccurrencesPortRequest { source, roles },
            options,
            cancellation.clone(),
        ),
        cancellation.clone(),
    )
    .await?;
    if response.repository != input.source.repository()
        || response.generation != input.source.generation()
        || !contract::same_geometry(&client_source_ref(&response.source)?, &input.source)
        || response.completeness.state != client::ResultCompletenessState::Complete
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let limits = options
        .effective_budget()
        .ok_or_else(|| internal(ToolExecutionFailure::Executor))?
        .limits();
    if response.usage.results != response.occurrences.len() as u64
        || response.provenance.len() > response.occurrences.len()
        || response.usage.rows > limits.rows
        || response.usage.results > limits.results
        || response.usage.source_bytes > limits.source_bytes
        || response.total_response_memory_bytes > limits.memory_bytes
        || response.usage.json_bytes > limits.json_bytes
        || response.usage.estimated_tokens > limits.estimated_tokens
        || u128::from(response.usage.elapsed_micros) > limits.duration.as_micros()
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let mut occurrences = Vec::new();
    occurrences
        .try_reserve_exact(response.occurrences.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for row in response.occurrences {
        if cancellation.is_cancelled() {
            return Err(internal(ToolExecutionFailure::Executor));
        }
        occurrences.push(map_occurrence(row)?);
    }
    let mut provenance = Vec::new();
    provenance
        .try_reserve_exact(response.provenance.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for row in response.provenance {
        if cancellation.is_cancelled() {
            return Err(internal(ToolExecutionFailure::Executor));
        }
        provenance.push(contract::OccurrenceProducer {
            id: row.id,
            repository: row.repository,
            generation: row.generation,
            producer_kind: row.producer_kind,
            producer_name: row.producer_name,
            producer_version: row.producer_version,
            configuration_hash: row.configuration_hash,
            binary_digest: row.binary_digest,
            frontend_version: row.frontend_version,
            language: row.language,
            tier: match row.tier {
                client::AnalysisTier::TierA => rootlight_ir::AnalysisTier::TierA,
                client::AnalysisTier::TierB => rootlight_ir::AnalysisTier::TierB,
                client::AnalysisTier::TierC => rootlight_ir::AnalysisTier::TierC,
                client::AnalysisTier::TierD => rootlight_ir::AnalysisTier::TierD,
            },
            build_context_digest: row.build_context_digest,
            rule: row.rule,
        });
    }
    let usage = response.usage;
    let output = contract::CodeOccurrencesEnvelope {
        schema_version: contract::CodeOccurrencesVersion::V1_0,
        repository: response.repository,
        generation: response.generation,
        truncated: false,
        next_cursor: RequiredNullable(None),
        completeness: contract_completeness(response.completeness)?,
        usage: UsageSummary {
            rows: usage.rows,
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: CacheStatus::NotApplicable,
            trace_id: "code-occurrences".to_owned(),
        },
        data: contract::CodeOccurrencesData {
            source: client_source_ref(&response.source)?,
            total_response_memory_bytes: response.total_response_memory_bytes,
            occurrences,
            provenance,
            read_usage: contract::SourceOccurrencesUsage {
                rows: usage.rows,
                results: usage.results,
                source_bytes: usage.source_bytes,
                memory_upper_bytes: usage.memory_upper_bytes,
                json_bytes: usage.json_bytes,
                estimated_tokens: usage.estimated_tokens,
                elapsed_micros: usage.elapsed_micros,
            },
        },
        trust: TrustClassification::UntrustedRepositoryData,
    };
    if !output.is_valid_for(&input) {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    serialize_complete(output, started_at, budget.limits, &cancellation, || {
        started_at.elapsed()
    })
}

pub(super) fn serialize_complete(
    output: contract::CodeOccurrencesEnvelope,
    started_at: Instant,
    limits: BudgetLimits,
    cancellation: &RequestCancellation,
    finishing_elapsed: impl FnOnce() -> Duration,
) -> Result<Map<String, Value>, ToolExecutionError> {
    let response =
        serialize_measured_success(output, started_at, limits, |output| &mut output.usage)?;
    // The fixed-point serializer freezes its reported timestamp before doing
    // JSON work. Admission must also cover that final work without mutating the
    // already measured response or its byte/token counters.
    let elapsed = finishing_elapsed();
    let maximum_ms = limits.maximums().time_ms;
    if elapsed > Duration::from_millis(maximum_ms) {
        return Err(final_response_budget_error(
            "wall_time_ms",
            maximum_ms,
            u64::try_from(elapsed.as_micros().div_ceil(1_000)).unwrap_or(u64::MAX),
        ));
    }
    if cancellation.is_cancelled() {
        return Err(internal(ToolExecutionFailure::Executor));
    }
    Ok(response)
}

fn client_role(role: contract::OccurrenceRole) -> client::OccurrenceRole {
    match role {
        contract::OccurrenceRole::Definition => client::OccurrenceRole::Definition,
        contract::OccurrenceRole::Declaration => client::OccurrenceRole::Declaration,
        contract::OccurrenceRole::Reference => client::OccurrenceRole::Reference,
        contract::OccurrenceRole::CallSite => client::OccurrenceRole::CallSite,
        contract::OccurrenceRole::TypeUse => client::OccurrenceRole::TypeUse,
        contract::OccurrenceRole::ImportUse => client::OccurrenceRole::ImportUse,
        contract::OccurrenceRole::Write => client::OccurrenceRole::Write,
        contract::OccurrenceRole::Read => client::OccurrenceRole::Read,
        contract::OccurrenceRole::InheritanceUse => client::OccurrenceRole::InheritanceUse,
        contract::OccurrenceRole::ImplementationUse => client::OccurrenceRole::ImplementationUse,
        contract::OccurrenceRole::DecoratorUse => client::OccurrenceRole::DecoratorUse,
        contract::OccurrenceRole::MacroUse => client::OccurrenceRole::MacroUse,
        contract::OccurrenceRole::RouteUse => client::OccurrenceRole::RouteUse,
        contract::OccurrenceRole::TestUse => client::OccurrenceRole::TestUse,
        contract::OccurrenceRole::Documentation => client::OccurrenceRole::Documentation,
        contract::OccurrenceRole::StringEvidence => client::OccurrenceRole::StringEvidence,
    }
}

fn contract_role(role: client::OccurrenceRole) -> contract::OccurrenceRole {
    match role {
        client::OccurrenceRole::Definition => contract::OccurrenceRole::Definition,
        client::OccurrenceRole::Declaration => contract::OccurrenceRole::Declaration,
        client::OccurrenceRole::Reference => contract::OccurrenceRole::Reference,
        client::OccurrenceRole::CallSite => contract::OccurrenceRole::CallSite,
        client::OccurrenceRole::TypeUse => contract::OccurrenceRole::TypeUse,
        client::OccurrenceRole::ImportUse => contract::OccurrenceRole::ImportUse,
        client::OccurrenceRole::Write => contract::OccurrenceRole::Write,
        client::OccurrenceRole::Read => contract::OccurrenceRole::Read,
        client::OccurrenceRole::InheritanceUse => contract::OccurrenceRole::InheritanceUse,
        client::OccurrenceRole::ImplementationUse => contract::OccurrenceRole::ImplementationUse,
        client::OccurrenceRole::DecoratorUse => contract::OccurrenceRole::DecoratorUse,
        client::OccurrenceRole::MacroUse => contract::OccurrenceRole::MacroUse,
        client::OccurrenceRole::RouteUse => contract::OccurrenceRole::RouteUse,
        client::OccurrenceRole::TestUse => contract::OccurrenceRole::TestUse,
        client::OccurrenceRole::Documentation => contract::OccurrenceRole::Documentation,
        client::OccurrenceRole::StringEvidence => contract::OccurrenceRole::StringEvidence,
    }
}

fn map_occurrence(
    row: client::SourceOccurrence,
) -> Result<contract::SourceOccurrence, ToolExecutionError> {
    let source = client_source_ref(&row.source)?;
    let evidence_source = row
        .evidence
        .source
        .as_ref()
        .map(client_source_ref)
        .transpose()?;
    let target = match row.target {
        client::OccurrenceTarget::Resolved { symbol } => {
            contract::OccurrenceTarget::Resolved { symbol }
        }
        client::OccurrenceTarget::Unresolved { text_hash } => {
            contract::OccurrenceTarget::Unresolved { text_hash }
        }
        client::OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness,
        } => contract::OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness: match completeness {
                client::CoverageStatus::Complete => rootlight_ir::CoverageStatus::Complete,
                client::CoverageStatus::Bounded => rootlight_ir::CoverageStatus::Bounded,
                client::CoverageStatus::Sampled => rootlight_ir::CoverageStatus::Sampled,
                client::CoverageStatus::Unknown => rootlight_ir::CoverageStatus::Unknown,
            },
        },
    };
    Ok(contract::SourceOccurrence {
        id: row.id,
        repository: row.repository,
        generation: row.generation,
        file: row.file,
        source,
        role: contract_role(row.role),
        enclosing: row.enclosing,
        target,
        syntactic_text_hash: row.syntactic_text_hash,
        syntax_kind: row.syntax_kind,
        provenance: row.provenance,
        confidence: row.confidence,
        evidence: contract::OccurrenceEvidence {
            source: evidence_source,
            derivation: row
                .evidence
                .derivation
                .into_iter()
                .map(|parent| match parent {
                    client::OccurrenceFactRef::File(id) => contract::OccurrenceFactRef::File(id),
                    client::OccurrenceFactRef::Entity(id) => {
                        contract::OccurrenceFactRef::Entity(id)
                    }
                    client::OccurrenceFactRef::Fact(id) => contract::OccurrenceFactRef::Fact(id),
                })
                .collect(),
        },
    })
}
