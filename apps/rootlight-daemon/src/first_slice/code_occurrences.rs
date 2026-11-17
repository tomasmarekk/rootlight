//! Exact-field occurrence projection through the retained canonical reader facade.
//! The response has no global coverage context, so this path cannot hydrate a
//! normalized generation merely to summarize unrelated language gaps.

use super::*;
use rootlight_ir::{FactRef, OccurrenceTarget, ProducerKind};
use rootlight_query::{OccurrenceProducer, SourceOccurrencesReadRequest};

pub(super) fn require_protocol(minor: u32) -> Result<(), PublicError> {
    if minor < rootlight_protocol::CODE_OCCURRENCES_PROTOCOL_MINOR {
        Err(unsupported_capability())
    } else {
        Ok(())
    }
}

pub(super) fn execute(
    service: &FirstSliceService,
    request: daemon::CodeOccurrencesRequest,
    context: &FirstSliceIpcContext,
) -> Result<daemon::CodeOccurrencesResponse, PublicError> {
    require_protocol(context.selected_protocol_minor)?;
    context
        .cancellation
        .check()
        .map_err(|error| cancellation_error(error.reason()))?;
    let source = source_ref_from_wire(request.source.as_ref().ok_or_else(invalid_argument)?)?;
    let roles = request
        .roles
        .map(|roles| {
            if roles.roles.len() > 16 || !roles.roles.windows(2).all(|pair| pair[0] < pair[1]) {
                return Err(invalid_argument());
            }
            roles
                .roles
                .into_iter()
                .map(role_from_wire)
                .collect::<Result<BTreeSet<_>, PublicError>>()
        })
        .transpose()?;
    let started = Instant::now();
    let budget = service_budget(context).query();
    let result = service
        .code_occurrences(
            SourceOccurrencesReadRequest::new(source, roles),
            budget,
            &context.cancellation,
        )
        .map_err(|error| service_error(error.into_service_error(&context.cancellation)))?;
    if !result.execution().is_complete() {
        return Err(internal_error());
    }
    let usage = result.usage();
    // JSON includes escaped labels and textual identities. Four times that
    // authenticated byte count plus wire record slots bounds the additional
    // owned projection without allocating a provisional response first.
    let projection_bytes = usage
        .json_bytes
        .checked_mul(4)
        .and_then(|bytes| {
            bytes.checked_add(
                (result.occurrences().len() as u64)
                    .checked_mul(std::mem::size_of::<daemon::SourceOccurrence>() as u64)?,
            )
        })
        .and_then(|bytes| {
            bytes.checked_add(
                (result.provenance().len() as u64)
                    .checked_mul(std::mem::size_of::<daemon::SourceOccurrenceProducer>() as u64)?,
            )
        })
        .ok_or_else(budget_exceeded)?;
    let total_response_memory_bytes = usage
        .memory_upper_bytes
        .checked_add(projection_bytes)
        .ok_or_else(budget_exceeded)?;
    if total_response_memory_bytes > budget.max_memory_bytes()
        || started.elapsed() > budget.max_duration()
    {
        return Err(budget_exceeded());
    }
    let mut occurrences = Vec::new();
    occurrences
        .try_reserve_exact(result.occurrences().len())
        .map_err(|_| resource_exhausted())?;
    for row in result.occurrences() {
        context
            .cancellation
            .check()
            .map_err(|error| cancellation_error(error.reason()))?;
        let target = match &row.target {
            OccurrenceTarget::Resolved { symbol } => {
                daemon::source_occurrence_target::Target::Resolved(symbol_to_wire(*symbol))
            }
            OccurrenceTarget::Unresolved { text_hash } => {
                daemon::source_occurrence_target::Target::UnresolvedTextHash(common::ContentHash {
                    value: text_hash.as_bytes().to_vec(),
                })
            }
            OccurrenceTarget::Candidates {
                symbols,
                total_count,
                completeness,
            } => daemon::source_occurrence_target::Target::Candidates(
                daemon::SourceOccurrenceCandidates {
                    symbols: symbols.iter().copied().map(symbol_to_wire).collect(),
                    total_count: *total_count,
                    completeness: match completeness {
                        CoverageStatus::Complete => 1,
                        CoverageStatus::Bounded => 2,
                        CoverageStatus::Sampled => 3,
                        CoverageStatus::Unknown => 4,
                        _ => return Err(unsupported_capability()),
                    },
                },
            ),
        };
        occurrences.push(daemon::SourceOccurrence {
            id: Some(fact_to_wire(row.id)),
            repository: Some(repository_to_wire(row.repository)),
            generation: Some(generation_to_wire(row.generation)),
            file: Some(file_to_wire(row.file)),
            source: Some(source_ref_to_wire(&row.source)),
            role: role_to_wire(row.role),
            enclosing: row.enclosing.map(symbol_to_wire),
            target: Some(daemon::SourceOccurrenceTarget {
                target: Some(target),
            }),
            syntactic_text_hash: Some(common::ContentHash {
                value: row.syntactic_text_hash.as_bytes().to_vec(),
            }),
            syntax_kind: row.syntax_kind.clone(),
            provenance: Some(fact_to_wire(row.provenance)),
            confidence: u32::from(row.confidence.get()),
            evidence: Some(daemon::SourceOccurrenceEvidence {
                source: row.evidence.source.as_ref().map(source_ref_to_wire),
                derivation: row
                    .evidence
                    .derivation
                    .iter()
                    .map(|parent| daemon::SourceOccurrenceFactRef {
                        identity: Some(match parent {
                            FactRef::File(id) => {
                                daemon::source_occurrence_fact_ref::Identity::File(file_to_wire(
                                    *id,
                                ))
                            }
                            FactRef::Entity(id) => {
                                daemon::source_occurrence_fact_ref::Identity::Entity(
                                    symbol_to_wire(*id),
                                )
                            }
                            FactRef::Fact(id) => {
                                daemon::source_occurrence_fact_ref::Identity::Fact(fact_to_wire(
                                    *id,
                                ))
                            }
                        }),
                    })
                    .collect(),
            }),
        });
    }
    let mut provenance = Vec::new();
    provenance
        .try_reserve_exact(result.provenance().len())
        .map_err(|_| resource_exhausted())?;
    for row in result.provenance() {
        context
            .cancellation
            .check()
            .map_err(|error| cancellation_error(error.reason()))?;
        provenance.push(producer_to_wire(row));
    }
    context
        .cancellation
        .check()
        .map_err(|error| cancellation_error(error.reason()))?;
    if started.elapsed() > budget.max_duration() {
        return Err(budget_exceeded());
    }
    Ok(daemon::CodeOccurrencesResponse {
        schema_version: Some(schema_version()),
        repository: Some(repository_to_wire(result.source().repository())),
        generation: Some(generation_to_wire(result.source().generation())),
        source: Some(source_ref_to_wire(result.source())),
        occurrences,
        provenance,
        completeness: Some(execution_completeness(
            result.execution().state(),
            &[],
            false,
            daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceNarrowScope,
        )),
        usage: Some(daemon::SourceOccurrencesUsage {
            rows: usage.rows,
            results: usage.results,
            source_bytes: usage.source_bytes,
            memory_upper_bytes: usage.memory_upper_bytes,
            json_bytes: usage.json_bytes,
            estimated_tokens: usage.estimated_tokens,
            elapsed_micros: usage.elapsed_micros,
        }),
        total_response_memory_bytes,
    })
}

fn fact_to_wire(id: FactId) -> common::FactId {
    common::FactId {
        value: id.as_bytes().to_vec(),
    }
}

fn role_from_wire(role: i32) -> Result<rootlight_ir::OccurrenceRole, PublicError> {
    match role {
        1 => Ok(rootlight_ir::OccurrenceRole::Definition),
        2 => Ok(rootlight_ir::OccurrenceRole::Declaration),
        3 => Ok(rootlight_ir::OccurrenceRole::Reference),
        4 => Ok(rootlight_ir::OccurrenceRole::CallSite),
        5 => Ok(rootlight_ir::OccurrenceRole::TypeUse),
        6 => Ok(rootlight_ir::OccurrenceRole::ImportUse),
        7 => Ok(rootlight_ir::OccurrenceRole::Write),
        8 => Ok(rootlight_ir::OccurrenceRole::Read),
        9 => Ok(rootlight_ir::OccurrenceRole::InheritanceUse),
        10 => Ok(rootlight_ir::OccurrenceRole::ImplementationUse),
        11 => Ok(rootlight_ir::OccurrenceRole::DecoratorUse),
        12 => Ok(rootlight_ir::OccurrenceRole::MacroUse),
        13 => Ok(rootlight_ir::OccurrenceRole::RouteUse),
        14 => Ok(rootlight_ir::OccurrenceRole::TestUse),
        15 => Ok(rootlight_ir::OccurrenceRole::Documentation),
        16 => Ok(rootlight_ir::OccurrenceRole::StringEvidence),
        _ => Err(invalid_argument()),
    }
}

fn role_to_wire(role: rootlight_ir::OccurrenceRole) -> i32 {
    match role {
        rootlight_ir::OccurrenceRole::Definition => 1,
        rootlight_ir::OccurrenceRole::Declaration => 2,
        rootlight_ir::OccurrenceRole::Reference => 3,
        rootlight_ir::OccurrenceRole::CallSite => 4,
        rootlight_ir::OccurrenceRole::TypeUse => 5,
        rootlight_ir::OccurrenceRole::ImportUse => 6,
        rootlight_ir::OccurrenceRole::Write => 7,
        rootlight_ir::OccurrenceRole::Read => 8,
        rootlight_ir::OccurrenceRole::InheritanceUse => 9,
        rootlight_ir::OccurrenceRole::ImplementationUse => 10,
        rootlight_ir::OccurrenceRole::DecoratorUse => 11,
        rootlight_ir::OccurrenceRole::MacroUse => 12,
        rootlight_ir::OccurrenceRole::RouteUse => 13,
        rootlight_ir::OccurrenceRole::TestUse => 14,
        rootlight_ir::OccurrenceRole::Documentation => 15,
        rootlight_ir::OccurrenceRole::StringEvidence => 16,
    }
}

fn producer_to_wire(row: &OccurrenceProducer) -> daemon::SourceOccurrenceProducer {
    let producer_kind = match row.producer_kind {
        ProducerKind::Parser => "parser",
        ProducerKind::Compiler => "compiler",
        ProducerKind::Scip => "scip",
        ProducerKind::BuildManifest => "build_manifest",
        ProducerKind::Git => "git",
        ProducerKind::RuntimeTrace => "runtime_trace",
        ProducerKind::Rule => "rule",
        ProducerKind::Heuristic => "heuristic",
        ProducerKind::UserConfiguration => "user_configuration",
        ProducerKind::Derivation => "derivation",
    };
    daemon::SourceOccurrenceProducer {
        id: Some(fact_to_wire(row.id)),
        repository: Some(repository_to_wire(row.repository)),
        generation: Some(generation_to_wire(row.generation)),
        producer_kind: producer_kind.to_owned(),
        producer_name: row.producer.name().to_owned(),
        producer_version: row.producer.version().to_owned(),
        configuration_hash: Some(common::ContentHash {
            value: row.producer.configuration_hash().as_bytes().to_vec(),
        }),
        binary_digest: Some(common::ContentHash {
            value: row.binary_digest.as_bytes().to_vec(),
        }),
        frontend_version: row.frontend_version.clone(),
        language: row.language.clone(),
        tier: analysis_tier_to_wire(row.tier) as i32,
        build_context_digest: Some(common::ContentHash {
            value: row.build_context.digest().as_bytes().to_vec(),
        }),
        rule: row.rule.clone(),
    }
}
