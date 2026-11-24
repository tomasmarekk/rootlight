//! Admission and complete-response custody for exact-source occurrence queries.
//! No symbol or location inference occurs at this transport boundary; each
//! returned retained role, candidate vector and producer remains indivisible.

use super::{
    FirstSliceEffectiveBudget, FirstSliceIpcRequest, FirstSliceIpcResponse, PublicError, common,
    daemon, first_slice_schema_matches, invalid_argument, require_first_slice_schema,
    validate_source_reference, wire_id_has_len,
};
use std::collections::BTreeSet;

pub(super) fn validate_request(
    request: &daemon::CodeOccurrencesRequest,
) -> Result<(), Box<PublicError>> {
    require_first_slice_schema(request.schema_version.as_ref())?;
    let source = request
        .source
        .as_ref()
        .ok_or_else(|| Box::new(invalid_argument("occurrence source is required")))?;
    validate_source_reference(source)?;
    if request.roles.as_ref().is_some_and(|roles| {
        roles.roles.len() > 16
            || !roles.roles.windows(2).all(|pair| pair[0] < pair[1])
            || roles.roles.iter().any(|role| !(1..=16).contains(role))
    }) {
        return Err(Box::new(invalid_argument(
            "occurrence role union is invalid",
        )));
    }
    Ok(())
}

pub(super) fn same_geometry(
    left: &daemon::FirstSliceSourceRef,
    right: &daemon::FirstSliceSourceRef,
) -> bool {
    validate_source_reference(left).is_ok()
        && validate_source_reference(right).is_ok()
        && left.repository == right.repository
        && left.generation == right.generation
        && left.file == right.file
        && left.content_hash == right.content_hash
        && left.start_byte == right.start_byte
        && left.end_byte == right.end_byte
}

fn fact_id(value: Option<&common::FactId>) -> Option<&[u8]> {
    value
        .map(|id| id.value.as_slice())
        .filter(|id| id.len() == 20)
}

fn target_is_valid(target: &daemon::SourceOccurrenceTarget) -> bool {
    use daemon::source_occurrence_target::Target;
    match target.target.as_ref() {
        Some(Target::Resolved(id)) => id.value.len() == 20,
        Some(Target::UnresolvedTextHash(hash)) => hash.value.len() == 32,
        Some(Target::Candidates(group)) => {
            group.symbols.iter().all(|id| id.value.len() == 20)
                && group
                    .symbols
                    .windows(2)
                    .all(|pair| pair[0].value < pair[1].value)
                && group.total_count >= group.symbols.len() as u64
                && (1..=4).contains(&group.completeness)
                && (group.completeness != 1 || group.total_count == group.symbols.len() as u64)
        }
        None => false,
    }
}

pub(super) fn correlates(
    request: &daemon::CodeOccurrencesRequest,
    response: &daemon::CodeOccurrencesResponse,
    minor: u32,
) -> bool {
    if minor < rootlight_protocol::CODE_OCCURRENCES_PROTOCOL_MINOR
        || validate_request(request).is_err()
        || !first_slice_schema_matches(response.schema_version.as_ref())
    {
        return false;
    }
    let (
        Some(expected),
        Some(source),
        Some(repository),
        Some(generation),
        Some(completeness),
        Some(usage),
    ) = (
        &request.source,
        &response.source,
        &response.repository,
        &response.generation,
        &response.completeness,
        &response.usage,
    )
    else {
        return false;
    };
    if !same_geometry(source, expected)
        || Some(repository) != expected.repository.as_ref()
        || Some(generation) != expected.generation.as_ref()
        || completeness.state
            != daemon::FirstSliceCompletenessState::FirstSliceCompletenessComplete as i32
        || !completeness.limiting_resources.is_empty()
        || completeness.continuation
            != daemon::FirstSliceContinuationAvailability::FirstSliceContinuationNotApplicable
                as i32
        || !completeness.guidance.is_empty()
        || usage.source_bytes != 0
        || usage.results != response.occurrences.len() as u64
        || usage.rows == 0
        || usage.rows < usage.results
        || usage.json_bytes == 0
        || usage.estimated_tokens != usage.json_bytes
        || usage.memory_upper_bytes == 0
        || response.total_response_memory_bytes < usage.memory_upper_bytes
        || response.total_response_memory_bytes
            > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_MEMORY_BYTES
        || usage.rows > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_ROWS
        || usage.results > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_RESULTS
        || usage.json_bytes > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_JSON_BYTES
        || usage.estimated_tokens > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_ESTIMATED_TOKENS
        || usage.elapsed_micros > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_DURATION_MICROS
        || !response
            .occurrences
            .windows(2)
            .all(|pair| fact_id(pair[0].id.as_ref()) < fact_id(pair[1].id.as_ref()))
        || !response
            .provenance
            .windows(2)
            .all(|pair| fact_id(pair[0].id.as_ref()) < fact_id(pair[1].id.as_ref()))
    {
        return false;
    }
    let mut needed = BTreeSet::new();
    for row in &response.occurrences {
        let (Some(own_source), Some(target), Some(evidence), Some(provenance)) = (
            &row.source,
            &row.target,
            &row.evidence,
            fact_id(row.provenance.as_ref()),
        ) else {
            return false;
        };
        if fact_id(row.id.as_ref()).is_none()
            || !same_geometry(own_source, expected)
            || row.repository != expected.repository
            || row.generation != expected.generation
            || row.file != expected.file
            || !(1..=16).contains(&row.role)
            || row.confidence > 1000
            || row.syntax_kind.is_empty()
            || !wire_id_has_len(row.syntactic_text_hash.as_ref().map(|id| &id.value), 32)
            || row
                .enclosing
                .as_ref()
                .is_some_and(|id| id.value.len() != 20)
            || request
                .roles
                .as_ref()
                .is_some_and(|roles| !roles.roles.contains(&row.role))
            || !target_is_valid(target)
            || evidence.source.as_ref().is_some_and(|source| {
                validate_source_reference(source).is_err()
                    || source.repository != expected.repository
                    || source.generation != expected.generation
            })
            || evidence
                .derivation
                .iter()
                .any(|parent| match parent.identity.as_ref() {
                    Some(daemon::source_occurrence_fact_ref::Identity::File(id)) => {
                        id.value.len() != 20
                    }
                    Some(daemon::source_occurrence_fact_ref::Identity::Entity(id)) => {
                        id.value.len() != 20
                    }
                    Some(daemon::source_occurrence_fact_ref::Identity::Fact(id)) => {
                        id.value.len() != 20
                    }
                    None => true,
                })
        {
            return false;
        }
        needed.insert(provenance);
    }
    let mut retained = BTreeSet::new();
    for producer in &response.provenance {
        let Some(id) = fact_id(producer.id.as_ref()) else {
            return false;
        };
        if !retained.insert(id)
            || producer.repository != expected.repository
            || producer.generation != expected.generation
            || !matches!(
                producer.producer_kind.as_str(),
                "parser"
                    | "compiler"
                    | "scip"
                    | "build_manifest"
                    | "git"
                    | "runtime_trace"
                    | "rule"
                    | "heuristic"
                    | "user_configuration"
                    | "derivation"
            )
            || producer.producer_name.is_empty()
            || producer.producer_version.is_empty()
            || producer.language.is_empty()
            || !wire_id_has_len(producer.configuration_hash.as_ref().map(|id| &id.value), 32)
            || !wire_id_has_len(producer.binary_digest.as_ref().map(|id| &id.value), 32)
            || !wire_id_has_len(
                producer.build_context_digest.as_ref().map(|id| &id.value),
                32,
            )
            || !matches!(
                daemon::FirstSliceAnalysisTier::try_from(producer.tier),
                Ok(daemon::FirstSliceAnalysisTier::FirstSliceTierA
                    | daemon::FirstSliceAnalysisTier::FirstSliceTierB
                    | daemon::FirstSliceAnalysisTier::FirstSliceTierC
                    | daemon::FirstSliceAnalysisTier::FirstSliceTierD)
            )
        {
            return false;
        }
    }
    retained == needed
}

pub(super) fn budget_correlates(
    request: &FirstSliceIpcRequest,
    response: &FirstSliceIpcResponse,
    budget: Option<FirstSliceEffectiveBudget>,
) -> bool {
    let (
        FirstSliceIpcRequest::CodeOccurrences(_),
        FirstSliceIpcResponse::CodeOccurrences(response),
    ) = (request, response)
    else {
        return true;
    };
    let Some(usage) = &response.usage else {
        return false;
    };
    budget.is_none_or(|budget| {
        usage.rows <= budget.rows
            && usage.results <= budget.results
            && usage.source_bytes <= budget.source_bytes
            && response.total_response_memory_bytes <= budget.memory_bytes
            && usage.json_bytes <= budget.json_bytes
            && usage.estimated_tokens <= budget.estimated_tokens
            && u128::from(usage.elapsed_micros) <= budget.duration.as_micros()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (
        daemon::CodeOccurrencesRequest,
        daemon::CodeOccurrencesResponse,
    ) {
        let source = daemon::FirstSliceSourceRef {
            repository: Some(common::RepositoryId { value: vec![1; 16] }),
            generation: Some(common::GenerationId { value: vec![2; 20] }),
            file: Some(common::FileId { value: vec![3; 20] }),
            start_byte: 60,
            end_byte: 63,
            content_hash: Some(common::ContentHash { value: vec![4; 32] }),
            start_line: None,
            end_line: None,
        };
        let fact = |value| {
            Some(common::FactId {
                value: vec![value; 20],
            })
        };
        let hash = || Some(common::ContentHash { value: vec![5; 32] });
        let producer = daemon::SourceOccurrenceProducer {
            id: fact(7),
            repository: source.repository.clone(),
            generation: source.generation.clone(),
            producer_kind: "parser".to_owned(),
            producer_name: "fixture".to_owned(),
            producer_version: "1".to_owned(),
            configuration_hash: hash(),
            binary_digest: hash(),
            frontend_version: None,
            language: "typescript".to_owned(),
            tier: daemon::FirstSliceAnalysisTier::FirstSliceTierB as i32,
            build_context_digest: hash(),
            rule: Some("field".to_owned()),
        };
        let row = daemon::SourceOccurrence {
            id: fact(8),
            repository: source.repository.clone(),
            generation: source.generation.clone(),
            file: source.file.clone(),
            source: Some(source.clone()),
            role: 3,
            enclosing: Some(common::SymbolId { value: vec![9; 20] }),
            target: Some(daemon::SourceOccurrenceTarget {
                target: Some(daemon::source_occurrence_target::Target::Candidates(
                    daemon::SourceOccurrenceCandidates {
                        symbols: (10..=12)
                            .map(|value| common::SymbolId {
                                value: vec![value; 20],
                            })
                            .collect(),
                        total_count: 3,
                        completeness: 1,
                    },
                )),
            }),
            syntactic_text_hash: hash(),
            syntax_kind: "typescript.import_name.reference".to_owned(),
            provenance: fact(7),
            confidence: 850,
            evidence: Some(daemon::SourceOccurrenceEvidence {
                source: Some(source.clone()),
                derivation: Vec::new(),
            }),
        };
        let schema = Some(common::ContractVersion { major: 1, minor: 0 });
        let request = daemon::CodeOccurrencesRequest {
            schema_version: schema,
            source: Some(source.clone()),
            roles: None,
        };
        let response = daemon::CodeOccurrencesResponse {
            schema_version: schema,
            repository: source.repository.clone(),
            generation: source.generation.clone(),
            source: Some(source),
            occurrences: vec![row],
            provenance: vec![producer],
            completeness: Some(daemon::FirstSliceCompleteness {
                state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessComplete as i32,
                limiting_resources: Vec::new(),
                continuation:
                    daemon::FirstSliceContinuationAvailability::FirstSliceContinuationNotApplicable
                        as i32,
                guidance: Vec::new(),
            }),
            usage: Some(daemon::SourceOccurrencesUsage {
                rows: 16,
                results: 1,
                source_bytes: 0,
                memory_upper_bytes: 8192,
                json_bytes: 4096,
                estimated_tokens: 4096,
                elapsed_micros: 10,
            }),
            total_response_memory_bytes: 16384,
        };
        (request, response)
    }
    #[test]
    fn exact_field_wire_preserves_complete_and_bounded_candidate_groups() {
        let (request, mut response) = fixture();
        assert!(validate_request(&request).is_ok());
        assert!(correlates(&request, &response, 31));
        assert!(!correlates(&request, &response, 30));
        let Some(daemon::source_occurrence_target::Target::Candidates(group)) =
            &mut response.occurrences[0].target.as_mut().unwrap().target
        else {
            unreachable!()
        };
        group.total_count = 8;
        group.completeness = 2;
        assert!(correlates(&request, &response, 31));
    }
    #[test]
    fn role_presence_is_closed_and_empty_does_not_bypass_source_shape_validation() {
        let (mut request, mut response) = fixture();
        request.roles = Some(daemon::SourceOccurrenceRoles { roles: Vec::new() });
        assert!(validate_request(&request).is_ok());
        assert!(!correlates(&request, &response, 31));
        response.occurrences.clear();
        response.provenance.clear();
        response.usage.as_mut().unwrap().results = 0;
        assert!(correlates(&request, &response, 31));
        request
            .source
            .as_mut()
            .unwrap()
            .content_hash
            .as_mut()
            .unwrap()
            .value
            .pop();
        assert!(validate_request(&request).is_err());
        for roles in [vec![0], vec![17], vec![3, 3], vec![6, 3]] {
            let (mut request, _) = fixture();
            request.roles = Some(daemon::SourceOccurrenceRoles { roles });
            assert!(validate_request(&request).is_err());
        }
    }
    #[test]
    fn foreign_source_producer_missing_ids_and_cropped_candidates_are_refused() {
        for mutation in [
            "source_hash",
            "span",
            "producer",
            "candidate_count",
            "duplicate_candidate",
            "owner",
            "usage",
            "memory",
            "partial",
        ] {
            let (request, mut response) = fixture();
            match mutation {
                "source_hash" => {
                    response.occurrences[0]
                        .source
                        .as_mut()
                        .unwrap()
                        .content_hash
                        .as_mut()
                        .unwrap()
                        .value[0] ^= 1
                }
                "span" => response.occurrences[0].source.as_mut().unwrap().end_byte += 1,
                "producer" => response.provenance[0].generation.as_mut().unwrap().value[0] ^= 1,
                "candidate_count" | "duplicate_candidate" => {
                    let Some(daemon::source_occurrence_target::Target::Candidates(group)) =
                        &mut response.occurrences[0].target.as_mut().unwrap().target
                    else {
                        unreachable!()
                    };
                    if mutation == "candidate_count" {
                        group.total_count = 4
                    } else {
                        group.symbols[1] = group.symbols[0].clone();
                    }
                }
                "owner" => {
                    response.occurrences[0]
                        .enclosing
                        .as_mut()
                        .unwrap()
                        .value
                        .pop();
                }
                "usage" => response.usage.as_mut().unwrap().results = 2,
                "memory" => {
                    response.total_response_memory_bytes =
                        rootlight_protocol::MAX_FIRST_SLICE_BUDGET_MEMORY_BYTES + 1
                }
                _ => {
                    response.completeness.as_mut().unwrap().state =
                        daemon::FirstSliceCompletenessState::FirstSliceCompletenessIndeterminate
                            as i32
                }
            }
            assert!(!correlates(&request, &response, 31), "{mutation}");
        }
    }
}
